//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/balyakin/homelink-gateway/internal/worker"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

func (client *peerClient) runTunnel(
	ctx context.Context,
	challenge homelinkv1.ControlChallenge,
	name string,
	duration time.Duration,
) (returnErr error) {
	file, err := openIntegrationTUN(name)
	if err != nil {
		return err
	}
	tunnelCtx, tunnelCancel := context.WithCancelCause(ctx)
	group, err := worker.NewGroup(tunnelCtx, tunnelCancel)
	if err != nil {
		return errors.Join(err, file.Close())
	}
	packets := make(chan []byte, 16)
	if err := group.Go("integration-tun-reader", func() error {
		return readIntegrationTUN(tunnelCtx, file, packets)
	}); err != nil {
		return errors.Join(err, file.Close())
	}
	defer func() {
		tunnelCancel(nil)
		closeErr := file.Close()
		waitCtx, waitCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		waitErr := group.Wait(waitCtx)
		waitCancel()
		returnErr = errors.Join(returnErr, closeErr, filterTunnelStop(waitErr))
	}()
	tagBytes, err := hex.DecodeString(challenge.SessionTagHex)
	if err != nil || len(tagBytes) != 8 {
		return errors.New("invalid tunnel session tag")
	}
	tag := binary.BigEndian.Uint64(tagBytes)
	deadline := time.NewTimer(duration)
	defer deadline.Stop()
	pingTicker := time.NewTicker(10 * time.Second)
	defer pingTicker.Stop()
	sequence, pingID := uint64(1), uint64(1)
	fmt.Printf("{\"state\":\"tunnel-ready\",\"device_id\":%q,\"tun_name\":%q}\n", client.bundle.DeviceID, name)
	for {
		select {
		case packet := <-packets:
			family, familyErr := homelinkv1.FamilyFromPacket(packet)
			if familyErr != nil {
				fmt.Printf("{\"state\":\"tun-packet-dropped\",\"bytes\":%d}\n", len(packet))
				continue
			}
			frame, frameErr := homelinkv1.EncodeFrame(family, tag, sequence, packet)
			if frameErr != nil {
				fmt.Printf("{\"state\":\"tun-packet-dropped\",\"bytes\":%d}\n", len(packet))
				continue
			}
			if sendErr := client.ip.Send(frame); sendErr != nil {
				return fmt.Errorf("send integration TUN packet: %w", sendErr)
			}
			if sequence == ^uint64(0) {
				return errors.New("integration TUN sequence exhausted")
			}
			sequence++
		case frame := <-client.ipInbox:
			decoded, decodeErr := homelinkv1.DecodeFrame(frame, tag)
			if decodeErr != nil {
				return errors.New("decode integration TUN frame")
			}
			written, writeErr := file.Write(decoded.Packet)
			if writeErr != nil || written != len(decoded.Packet) {
				return errors.Join(errors.New("write integration TUN packet"), writeErr, shortWrite(written, len(decoded.Packet)))
			}
		case now := <-pingTicker.C:
			if err := client.sendPing(tunnelCtx, pingID, now); err != nil {
				return err
			}
			pingID++
		case <-deadline.C:
			return nil
		case err := <-client.peerFailure:
			return err
		case <-tunnelCtx.Done():
			return context.Cause(tunnelCtx)
		}
	}
}

func (client *peerClient) sendPing(ctx context.Context, identifier uint64, now time.Time) error {
	ping, err := json.Marshal(homelinkv1.ControlPing{
		Version: 1, Type: "ping", ID: identifier, SentAtMS: now.UnixMilli(),
	})
	if err != nil || client.control.SendText(string(ping)) != nil {
		return errors.New("send tunnel control ping")
	}
	message, err := receiveBytes(ctx, client.controlInbox, client.peerFailure)
	if err != nil {
		return err
	}
	var pong homelinkv1.ControlPong
	if err := homelinkv1.StrictDecode(message, homelinkv1.ControlPongShape, &pong); err != nil ||
		pong.ID != identifier || pong.SentAtMS != now.UnixMilli() {
		return errors.New("invalid tunnel control pong")
	}
	return nil
}

func openIntegrationTUN(name string) (*os.File, error) {
	descriptor, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("open integration TUN")
	}
	closeDescriptor := true
	defer func() {
		if closeDescriptor {
			_ = unix.Close(descriptor)
		}
	}()
	if err := unix.SetNonblock(descriptor, true); err != nil {
		return nil, errors.New("set integration TUN nonblocking")
	}
	request, err := unix.NewIfreq(name)
	if err != nil {
		return nil, errors.New("invalid integration TUN name")
	}
	request.SetUint16(uint16(unix.IFF_TUN | unix.IFF_NO_PI))
	if err := unix.IoctlIfreq(descriptor, unix.TUNSETIFF, request); err != nil {
		return nil, errors.New("attach integration TUN")
	}
	file := os.NewFile(uintptr(descriptor), "/dev/net/tun:"+name)
	if file == nil {
		return nil, errors.New("wrap integration TUN")
	}
	closeDescriptor = false
	return file, nil
}

func readIntegrationTUN(ctx context.Context, file *os.File, packets chan<- []byte) error {
	buffer := make([]byte, homelinkv1.MaxIPPacketLen)
	for {
		if err := file.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return errors.New("set integration TUN read deadline")
		}
		count, err := file.Read(buffer)
		if err != nil {
			var networkError net.Error
			if errors.As(err, &networkError) && networkError.Timeout() {
				if context.Cause(ctx) != nil {
					return context.Cause(ctx)
				}
				continue
			}
			if context.Cause(ctx) != nil && errors.Is(err, os.ErrClosed) {
				return context.Cause(ctx)
			}
			return errors.New("read integration TUN")
		}
		owned := append([]byte(nil), buffer[:count]...)
		select {
		case packets <- owned:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func shortWrite(written, expected int) error {
	if written == expected {
		return nil
	}
	return io.ErrShortWrite
}

func filterTunnelStop(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}
