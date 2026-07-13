package bootstrap

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/balyakin/homelink-gateway/internal/adapter/devicestore"
	"github.com/balyakin/homelink-gateway/internal/adapter/httpserver"
	"github.com/balyakin/homelink-gateway/internal/adapter/observability"
	pionadapter "github.com/balyakin/homelink-gateway/internal/adapter/pion"
	adapterratelimit "github.com/balyakin/homelink-gateway/internal/adapter/ratelimit"
	"github.com/balyakin/homelink-gateway/internal/adapter/signalingws"
	"github.com/balyakin/homelink-gateway/internal/adapter/tun"
	"github.com/balyakin/homelink-gateway/internal/application/devices"
	"github.com/balyakin/homelink-gateway/internal/application/router"
	"github.com/balyakin/homelink-gateway/internal/application/session"
	"github.com/balyakin/homelink-gateway/internal/domain/device"
	"github.com/balyakin/homelink-gateway/internal/platform/buildinfo"
	"github.com/balyakin/homelink-gateway/internal/platform/config"
	platformlogging "github.com/balyakin/homelink-gateway/internal/platform/logging"
	platformmetrics "github.com/balyakin/homelink-gateway/internal/platform/metrics"
	platformratelimit "github.com/balyakin/homelink-gateway/internal/platform/ratelimit"
	"github.com/balyakin/homelink-gateway/internal/platform/systemdnotify"
	"github.com/balyakin/homelink-gateway/internal/worker"
	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var (
	// ErrDaemonConfiguration classifies invalid configuration or secrets.
	ErrDaemonConfiguration = errors.New("daemon configuration invalid")
	// ErrDaemonInstallation classifies missing privileged installation prerequisites.
	ErrDaemonInstallation = errors.New("daemon installation incomplete")
	// ErrServerShutdown is the clean process-tree cancellation cause.
	ErrServerShutdown = session.ErrShutdown
)

type daemonFatalSink struct {
	once      sync.Once
	cancel    context.CancelCauseFunc
	markFatal func()
}

func (sink *daemonFatalSink) Fail(err error) {
	if err == nil {
		return
	}
	sink.once.Do(func() {
		if sink.markFatal != nil {
			sink.markFatal()
		}
		sink.cancel(err)
	})
}

// RunDaemon composes, starts, reloads and shuts down the complete gateway.
func RunDaemon(parent context.Context, configPath string) (returnErr error) {
	if parent == nil || configPath == "" {
		return ErrDaemonConfiguration
	}
	serverCtx, serverCancel := context.WithCancelCause(parent)
	defer serverCancel(nil)
	health := &httpserver.HealthState{}
	fatalSink := &daemonFatalSink{cancel: serverCancel, markFatal: health.MarkFatal}
	loaded, err := config.Load(serverCtx, configPath, config.NewValidator())
	if err != nil {
		return errors.Join(ErrDaemonConfiguration, err)
	}
	gid, err := groupID()
	if err != nil {
		return errors.Join(ErrDaemonInstallation, err)
	}
	secrets, err := config.LoadSecrets(serverCtx, loaded, gid)
	if err != nil {
		return errors.Join(ErrDaemonConfiguration, err)
	}
	logger, err := platformlogging.New(os.Stderr, loaded.Logging.Level, loaded.Logging.Format, secrets.LogSalt)
	if err != nil {
		return errors.Join(ErrDaemonConfiguration, err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return errors.Join(ErrDaemonInstallation, err)
	}
	repository, err := devicestore.NewRepository(loaded.Devices.Directory, gid)
	if err != nil {
		return errors.Join(ErrDaemonConfiguration, err)
	}
	loadCtx, loadCancel := context.WithTimeout(serverCtx, 5*time.Second)
	snapshot, err := repository.Load(loadCtx)
	loadCancel()
	if err != nil {
		return errors.Join(ErrDaemonConfiguration, err)
	}
	tunFile, err := tun.Open(loaded.Network.TUNName)
	if err != nil {
		return errors.Join(ErrDaemonInstallation, err)
	}
	defer func() {
		if tunFile != nil {
			returnErr = errors.Join(returnErr, tunFile.Close())
		}
	}()
	if err := tun.VerifyInterface(loaded.Network.TUNName, loaded.Network.MTU); err != nil {
		return errors.Join(ErrDaemonInstallation, err)
	}
	tunDevice, err := tun.NewDevice(tunFile)
	if err != nil {
		return errors.Join(ErrDaemonInstallation, err)
	}
	counters := &platformmetrics.Counters{}
	tunWriter, err := tun.NewWriter(tunFile)
	if err != nil {
		return err
	}
	applicationMetrics, err := observability.NewMetrics(counters)
	if err != nil {
		return err
	}
	registry, err := router.NewRegistry(loaded.Devices.MaxActiveSessions)
	if err != nil {
		return errors.Join(ErrDaemonConfiguration, err)
	}
	if err := registry.ConfigureDataPlane(
		tunWriter,
		fatalSink,
		applicationMetrics,
		uint64(loaded.Security.MaxDataChannelBuffered), //nolint:gosec // G115: exact positive validated limit
		time.Duration(loaded.Security.DeadAfterSec)*time.Second,
	); err != nil {
		return err
	}
	platformLimiter := platformratelimit.New(counters.RateLimitTableFull)
	deviceLimiter, err := adapterratelimit.New(platformLimiter)
	if err != nil {
		return err
	}
	var dummyPSK [32]byte
	if _, err := rand.Read(dummyPSK[:]); err != nil {
		return errors.New("generate process authentication key")
	}
	pionAPI, err := pionadapter.NewAPI(pionadapter.APIConfig{
		UDPPortMin: loaded.WebRTC.UDPPortMin,
		UDPPortMax: loaded.WebRTC.UDPPortMax,
		PublicIPs:  loaded.WebRTC.PublicIPs,
		EnableUDP4: loaded.WebRTC.EnableUDP4,
		EnableUDP6: loaded.WebRTC.EnableUDP6,
	})
	if err != nil {
		return errors.Join(ErrDaemonConfiguration, err)
	}
	peerFactory, err := pionadapter.NewFactory(pionAPI, applicationMetrics)
	if err != nil {
		return err
	}
	applicationLogger, err := observability.NewLogger(logger)
	if err != nil {
		return err
	}
	limits := session.Limits{
		InitialHandshake: time.Duration(loaded.Security.InitialHandshakeTimeoutSec) * time.Second,
		OfferTimeout:     time.Duration(loaded.Security.OfferTimeoutSec) * time.Second,
		ControlAuth:      time.Duration(loaded.Security.ControlAuthTimeoutSec) * time.Second,
		ControlIdle:      time.Duration(loaded.Security.DeadAfterSec) * time.Second,
		Cleanup:          time.Duration(loaded.Security.GracefulCloseTimeoutSec) * time.Second,
		MaxRemoteICE:     uint32(loaded.Security.MaxPendingICECandidates), //nolint:gosec // G115: exact uint32 limit
		MaxControlBytes:  loaded.Security.MaxControlMessageBytes,
		MaxIPFrameBytes:  homelinkv1.MaxFrameLen,
	}
	sessionService, err := session.NewService(
		repository,
		peerFactory,
		registry,
		deviceLimiter,
		fatalSink,
		applicationMetrics,
		applicationLogger,
		dummyPSK,
		limits,
	)
	if err != nil {
		return err
	}
	if err := sessionService.Configure(makeSessionRuntime(loaded, secrets)); err != nil {
		return errors.Join(ErrDaemonConfiguration, err)
	}
	signalHandler, err := signalingws.NewHandler(
		sessionService,
		platformLimiter,
		logger,
		counters,
		serverCtx,
		fatalSink,
		loaded.Signaling.AllowedOrigins,
	)
	if err != nil {
		return err
	}
	signalMux := http.NewServeMux()
	signalMux.Handle("/v1/signal", signalHandler)
	diagnosticMux := http.NewServeMux()
	diagnosticMux.Handle("/healthz", httpserver.HealthHandler(health))
	diagnosticMux.Handle("/metrics", httpserver.MetricsHandler(counters))
	signalServer, err := httpserver.NewServer(
		loaded.Listen.HTTP, signalMux, loaded.Listen.MaxHeaderBytes, serverCtx, fatalSink, logger,
	)
	if err != nil {
		return err
	}
	diagnosticServer, err := httpserver.NewServer(
		loaded.Listen.Metrics, diagnosticMux, loaded.Listen.MaxHeaderBytes, serverCtx, fatalSink, logger,
	)
	if err != nil {
		return err
	}
	listenConfig := net.ListenConfig{}
	signalListener, err := listenConfig.Listen(serverCtx, "tcp", loaded.Listen.HTTP)
	if err != nil {
		return errors.Join(ErrDaemonInstallation, err)
	}
	diagnosticListener, err := listenConfig.Listen(serverCtx, "tcp", loaded.Listen.Metrics)
	if err != nil {
		return errors.Join(ErrDaemonInstallation, err, signalListener.Close())
	}
	listenersOwned := true
	defer func() {
		if listenersOwned {
			returnErr = errors.Join(returnErr, signalListener.Close(), diagnosticListener.Close())
		}
	}()
	group, err := worker.NewGroup(serverCtx, serverCancel)
	if err != nil {
		return err
	}
	if err := group.Go("signaling-http", serveHTTP(signalServer, signalListener)); err != nil {
		return err
	}
	if err := group.Go("diagnostics-http", serveHTTP(diagnosticServer, diagnosticListener)); err != nil {
		return err
	}
	if err := group.Go("rate-limit-cleanup", func() error { return platformLimiter.RunCleanup(serverCtx) }); err != nil {
		return err
	}
	heartbeatReady := make(chan struct{})
	var heartbeatOnce sync.Once
	if err := group.Go("tun-reader", func() error {
		return router.RunFromTUN(
			serverCtx,
			tunDevice,
			registry,
			applicationMetrics,
			fatalSink,
			func(now time.Time) {
				health.Heartbeat(now)
				heartbeatOnce.Do(func() { close(heartbeatReady) })
			},
		)
	}); err != nil {
		return err
	}
	clockWatchdog := func() error { return runClockWatchdog(serverCtx, counters, logger) }
	if err := group.Go("clock-watchdog", clockWatchdog); err != nil {
		return err
	}
	systemdWatchdogInterval := time.Duration(loaded.Security.PingIntervalSec) * time.Second
	systemdWatchdog := func() error {
		return runSystemdWatchdog(serverCtx, health, fatalSink, systemdWatchdogInterval)
	}
	if err := group.Go("systemd-watchdog", systemdWatchdog); err != nil {
		return err
	}
	select {
	case <-heartbeatReady:
	case <-serverCtx.Done():
		return context.Cause(serverCtx)
	case <-time.After(6 * time.Second):
		return errors.New("TUN heartbeat did not start")
	}
	health.MarkReady()
	if err := systemdnotify.Notify(serverCtx, "READY=1"); err != nil {
		fatalSink.Fail(err)
	} else {
		logger.Startup(serverCtx, buildinfo.Version)
	}
	stopCtx, stopSignals := signal.NotifyContext(parent, syscall.SIGTERM, syscall.SIGINT)
	defer stopSignals()
	stopServer := context.AfterFunc(stopCtx, func() {
		serverCancel(ErrServerShutdown)
	})
	defer stopServer()
	reloadSignals := make(chan os.Signal, 1)
	signal.Notify(reloadSignals, syscall.SIGHUP)
	defer signal.Stop(reloadSignals)
	cleanStop := false

	for serverCtx.Err() == nil {
		select {
		case <-reloadSignals:
			for rerun := true; rerun && serverCtx.Err() == nil; {
				snapshot, loaded, secrets = reloadDaemon(
					serverCtx,
					configPath,
					gid,
					loaded,
					secrets,
					snapshot,
					repository,
					registry,
					sessionService,
					platformLimiter,
					logger,
					counters,
					fatalSink,
				)
				select {
				case <-reloadSignals:
					rerun = true
				default:
					rerun = false
				}
			}
		case <-serverCtx.Done():
		}
	}
	cleanStop = cleanStop || stopCtx.Err() != nil
	health.MarkStopping()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.WithoutCancel(serverCtx), 9*time.Second)
	defer shutdownCancel()
	notifyCtx, notifyCancel := context.WithTimeout(shutdownCtx, 500*time.Millisecond)
	notifyErr := systemdnotify.Notify(notifyCtx, "STOPPING=1")
	notifyCancel()
	httpShutdownCtx, httpShutdownCancel := context.WithCancelCause(shutdownCtx)
	httpShutdownGroup, err := worker.NewGroup(httpShutdownCtx, httpShutdownCancel)
	if err != nil {
		return err
	}
	var httpErrorsMutex sync.Mutex
	var httpErrors []error
	for _, server := range []*http.Server{signalServer, diagnosticServer} {
		current := server
		shutdownServer := func() error {
			shutdownErr := current.Shutdown(shutdownCtx)
			httpErrorsMutex.Lock()
			httpErrors = append(httpErrors, shutdownErr)
			httpErrorsMutex.Unlock()
			return nil
		}
		if groupErr := httpShutdownGroup.Go("http-shutdown", shutdownServer); groupErr != nil {
			httpErrorsMutex.Lock()
			httpErrors = append(httpErrors, groupErr)
			httpErrorsMutex.Unlock()
		}
	}
	cancelErr := registry.CancelAll(shutdownCtx, ErrServerShutdown)
	serverCancel(ErrServerShutdown)
	tunCloseErr := tunDevice.Close()
	tunFile = nil
	waitErr := group.Wait(shutdownCtx)
	if errors.Is(waitErr, worker.ErrWorkerPanic) {
		counters.WorkerPanic()
	}
	httpWaitErr := httpShutdownGroup.Wait(shutdownCtx)
	httpShutdownCancel(nil)
	httpErrorsMutex.Lock()
	httpError := errors.Join(httpErrors...)
	httpErrorsMutex.Unlock()
	listenersOwned = false
	closeErr := errors.Join(signalListener.Close(), diagnosticListener.Close())
	logger.Shutdown(shutdownCtx, func() string {
		if cleanStop {
			return "signal"
		}
		return "fatal"
	}())
	joined := errors.Join(
		notifyErr,
		cancelErr,
		tunCloseErr,
		waitErr,
		httpWaitErr,
		closeErr,
		httpError,
	)
	if cleanStop {
		return filterShutdownErrors(joined)
	}
	return errors.Join(context.Cause(serverCtx), joined)
}

func serveHTTP(server *http.Server, listener net.Listener) func() error {
	return func() error {
		err := server.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	}
}

func makeSessionRuntime(loaded config.Config, secrets config.Secrets) session.RuntimeConfig {
	servers := make([]session.ICEServer, 0, len(secrets.ICEServers))
	for _, server := range secrets.ICEServers {
		servers = append(servers, session.ICEServer{
			URLs:       append([]string(nil), server.URLs...),
			Username:   server.Username,
			Credential: server.Credential,
		})
	}
	return session.RuntimeConfig{
		PeerConfig: session.PeerConfig{
			ICETransportPolicy: loaded.WebRTC.ICETransportPolicy,
			ICEServers:         servers,
		},
		DNSServers: loaded.Network.DNSServers,
		BypassIPv4: loaded.Public.BootstrapBypassIPs,
		BypassIPv6: loaded.Public.BootstrapBypassIPv6,
	}
}

func reloadDaemon(
	ctx context.Context,
	path string,
	gid uint32,
	current config.Config,
	currentSecrets config.Secrets,
	currentSnapshot device.Snapshot,
	repository *devicestore.Repository,
	registry *router.Registry,
	service *session.Service,
	limiter *platformratelimit.Limiter,
	logger *platformlogging.Logger,
	counters *platformmetrics.Counters,
	fatal *daemonFatalSink,
) (device.Snapshot, config.Config, config.Secrets) {
	if err := systemdnotify.Notify(ctx, "RELOADING=1"); err != nil {
		counters.ReloadFailure()
		fatal.Fail(errors.Join(errors.New("systemd reload notification failed"), err))
		return currentSnapshot, current, currentSecrets
	}
	reloadCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	candidate, err := config.Load(reloadCtx, path, config.NewValidator())
	var candidateSecrets config.Secrets
	if err == nil {
		candidateSecrets, err = config.LoadSecrets(reloadCtx, candidate, gid)
	}
	if err == nil && candidateSecrets.LogSalt != currentSecrets.LogSalt {
		err = errors.New("reload requires restart")
	}
	if err == nil && len(config.RestartOnlyDiff(current, candidate)) != 0 {
		err = errors.New("reload requires restart")
	}
	candidateRuntime := makeSessionRuntime(candidate, candidateSecrets)
	if err == nil {
		err = session.ValidateRuntimeConfig(candidateRuntime)
	}
	var candidateSnapshot device.Snapshot
	var affected []string
	published := false
	if err == nil {
		candidateSnapshot, published, err = repository.Reload(
			reloadCtx,
			func(snapshot device.Snapshot) (func(), error) {
				var applyErr error
				affected, applyErr = devices.ReloadDiff(currentSnapshot, snapshot)
				if applyErr != nil {
					return nil, applyErr
				}
				existing := make(map[string]struct{}, len(snapshot.Records()))
				for _, record := range snapshot.Records() {
					existing[record.DeviceID] = struct{}{}
				}
				if applyErr = limiter.RemoveDevices(reloadCtx, existing); applyErr != nil {
					return nil, applyErr
				}
				if applyErr = service.Configure(candidateRuntime); applyErr != nil {
					return nil, applyErr
				}
				if applyErr = logger.SetLevel(candidate.Logging.Level); applyErr != nil {
					return nil, applyErr
				}
				if !reflect.DeepEqual(currentSecrets.ICEServers, candidateSecrets.ICEServers) {
					return registry.CancelAllDeferred(session.ErrCredentialChanged), nil
				}
				return registry.CancelDevicesDeferred(affected, session.ErrDeviceRevoked), nil
			},
		)
	}
	if err != nil {
		counters.ReloadFailure()
		if published {
			fatal.Fail(errors.New("reload device lock release failed"))
			return candidateSnapshot, candidate, candidateSecrets
		}
		logger.Reload(ctx, len(currentSnapshot.Records()), false, "rejected")
		finishReloadNotification(ctx, "STATUS=reload rejected", fatal)
		return currentSnapshot, current, currentSecrets
	}
	logger.Reload(ctx, len(candidateSnapshot.Records()), true, "none")
	finishReloadNotification(ctx, "STATUS=reload complete", fatal)
	return candidateSnapshot, candidate, candidateSecrets
}

func finishReloadNotification(ctx context.Context, status string, fatal *daemonFatalSink) {
	statusErr := systemdnotify.Notify(ctx, status)
	readyErr := systemdnotify.Notify(ctx, "READY=1")
	if err := errors.Join(statusErr, readyErr); err != nil {
		fatal.Fail(errors.Join(errors.New("systemd reload completion notification failed"), err))
	}
}

func runClockWatchdog(ctx context.Context, counters *platformmetrics.Counters, logger *platformlogging.Logger) error {
	var lastWarning time.Time
	check := func() {
		var value unix.Timex
		state, err := unix.Adjtimex(&value)
		unsynchronized := err != nil || value.Status&unix.STA_UNSYNC != 0 || state == unix.TIME_ERROR
		counters.SetClockUnsynchronized(unsynchronized)
		now := time.Now()
		if unsynchronized && (lastWarning.IsZero() || now.Sub(lastWarning) >= time.Hour) {
			logger.ClockUnsynchronized()
			lastWarning = now
		}
	}
	check()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-ticker.C:
			check()
		}
	}
}

func runSystemdWatchdog(
	ctx context.Context,
	health *httpserver.HealthState,
	fatal *daemonFatalSink,
	interval time.Duration,
) error {
	if interval != 10*time.Second {
		return errors.New("invalid systemd watchdog interval")
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case now := <-ticker.C:
			if !health.Healthy(now) {
				continue
			}
			if err := systemdnotify.Notify(ctx, "WATCHDOG=1"); err != nil {
				failures++
				if failures >= 3 {
					fatal.Fail(errors.New("systemd watchdog notification failed"))
					return errors.New("systemd watchdog notification failed")
				}
			} else {
				failures = 0
			}
		}
	}
}

func filterShutdownErrors(err error) error {
	if err == nil {
		return nil
	}
	type joined interface{ Unwrap() []error }
	if value, ok := err.(joined); ok {
		filtered := make([]error, 0, len(value.Unwrap()))
		for _, child := range value.Unwrap() {
			if child = filterShutdownErrors(child); child != nil {
				filtered = append(filtered, child)
			}
		}
		return errors.Join(filtered...)
	}
	expectedShutdown := errors.Is(err, ErrServerShutdown) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, os.ErrClosed)
	if expectedShutdown {
		return nil
	}
	return err
}
