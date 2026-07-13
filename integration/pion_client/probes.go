package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

const probeWait = 500 * time.Millisecond

func (client *peerClient) probeNegativePackets(
	ctx context.Context,
	challenge homelinkv1.ControlChallenge,
) error {
	source, destination, tag, err := client.packetFields(challenge)
	if err != nil {
		return err
	}
	spoofed, err := makeUDPv4(netip.MustParseAddr("10.73.0.254"), destination, 41001, client.options.targetPort, []byte("spoof"))
	if err != nil {
		return err
	}
	private, err := makeUDPv4(source, netip.MustParseAddr("192.168.1.1"), 41002, 53, []byte("private"))
	if err != nil {
		return err
	}
	valid, err := makeUDPv4(source, destination, 41003, client.options.targetPort, []byte("invalid-frame"))
	if err != nil {
		return err
	}
	wrongTag := tag + 1
	if wrongTag == 0 {
		wrongTag = 1
	}
	badTag, err := homelinkv1.EncodeFrame(homelinkv1.FrameIPv4, wrongTag, 3, valid)
	if err != nil {
		return errors.New("encode bad-tag probe")
	}
	badFrame, err := homelinkv1.EncodeFrame(homelinkv1.FrameIPv4, tag, 4, valid)
	if err != nil {
		return errors.New("encode bad-frame probe")
	}
	badFrame[0] ^= 0xff
	ipv6Source, err := netip.ParseAddr(challenge.ClientIPv6)
	if err != nil {
		return errors.New("invalid challenge IPv6 address")
	}
	ipv6, err := makeUDPv6(ipv6Source, netip.MustParseAddr("2606:4700:4700::1111"), 41004, 53, []byte("ipv6"))
	if err != nil {
		return err
	}
	probes := []struct {
		name   string
		family byte
		tag    uint64
		packet []byte
		frame  []byte
	}{
		{name: "source-spoof", family: homelinkv1.FrameIPv4, tag: tag, packet: spoofed},
		{name: "private-destination", family: homelinkv1.FrameIPv4, tag: tag, packet: private},
		{name: "bad-tag", frame: badTag},
		{name: "bad-frame", frame: badFrame},
		{name: "ipv6", family: homelinkv1.FrameIPv6, tag: tag, packet: ipv6},
	}
	for sequence, probe := range probes {
		frame := probe.frame
		if frame == nil {
			frame, err = homelinkv1.EncodeFrame(probe.family, probe.tag, uint64(sequence+10), probe.packet)
			if err != nil {
				return fmt.Errorf("encode %s probe: %w", probe.name, err)
			}
		}
		if err := client.sendAndExpectDrop(ctx, frame, probe.name); err != nil {
			return err
		}
	}
	fmt.Printf("{\"state\":\"negative-probes-ok\",\"device_id\":%q}\n", client.bundle.DeviceID)
	return nil
}

func (client *peerClient) probeOldTag(
	ctx context.Context,
	challenge homelinkv1.ControlChallenge,
	path string,
) error {
	// The privileged integration harness supplies this mode-0600 temporary path.
	//nolint:gosec // G304: the test harness owns the old-tag input path
	data, err := os.ReadFile(path)
	if err != nil {
		return errors.New("read old session tag")
	}
	oldTagBytes, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(oldTagBytes) != 8 {
		return errors.New("invalid old session tag")
	}
	oldTag := binary.BigEndian.Uint64(oldTagBytes)
	source, destination, currentTag, err := client.packetFields(challenge)
	if err != nil {
		return err
	}
	if oldTag == 0 || oldTag == currentTag {
		return errors.New("old session tag was unexpectedly reused")
	}
	packet, err := makeUDPv4(source, destination, 42000, client.options.targetPort, []byte("old-session-tag"))
	if err != nil {
		return err
	}
	frame, err := homelinkv1.EncodeFrame(homelinkv1.FrameIPv4, oldTag, 1, packet)
	if err != nil {
		return errors.New("encode old-tag probe")
	}
	if err := client.sendAndExpectDrop(ctx, frame, "old-session-tag"); err != nil {
		return err
	}
	fmt.Printf("{\"state\":\"old-tag-rejected\",\"device_id\":%q}\n", client.bundle.DeviceID)
	return nil
}

func (client *peerClient) packetFields(
	challenge homelinkv1.ControlChallenge,
) (netip.Addr, netip.Addr, uint64, error) {
	source, sourceErr := netip.ParseAddr(challenge.ClientIPv4)
	destination, destinationErr := netip.ParseAddr(client.options.targetIP)
	tagBytes, tagErr := hex.DecodeString(challenge.SessionTagHex)
	if sourceErr != nil || destinationErr != nil || !source.Is4() || !destination.Is4() ||
		tagErr != nil || len(tagBytes) != 8 {
		return netip.Addr{}, netip.Addr{}, 0, errors.New("invalid integration packet fields")
	}
	return source, destination, binary.BigEndian.Uint64(tagBytes), nil
}

func (client *peerClient) sendAndExpectDrop(ctx context.Context, frame []byte, name string) error {
	if err := client.ip.Send(frame); err != nil {
		return fmt.Errorf("send %s probe: %w", name, err)
	}
	timer := time.NewTimer(probeWait)
	defer timer.Stop()
	select {
	case <-client.ipInbox:
		return fmt.Errorf("%s probe reached the reply path", name)
	case err := <-client.peerFailure:
		return err
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (client *peerClient) sendBurst(challenge homelinkv1.ControlChallenge, count int) error {
	source, destination, tag, err := client.packetFields(challenge)
	if err != nil {
		return err
	}
	for index := 0; index < count; index++ {
		packet, packetErr := makeUDPv4(source, destination, uint16(43000+index%1000), client.options.targetPort, []byte("burst"))
		if packetErr != nil {
			return packetErr
		}
		frame, frameErr := homelinkv1.EncodeFrame(homelinkv1.FrameIPv4, tag, uint64(index+100), packet)
		if frameErr != nil || client.ip.Send(frame) != nil {
			return errors.New("send integration packet burst")
		}
	}
	fmt.Printf("{\"state\":\"burst-sent\",\"device_id\":%q,\"packets\":%d}\n", client.bundle.DeviceID, count)
	return nil
}
