package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/G-A-S-UNIVERSE/airing-go/internal/akvorado"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/enricher"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/eventbus"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/librenms"
	_ "github.com/G-A-S-UNIVERSE/airing-go/internal/olt/generic"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/olt/zte"
	"github.com/G-A-S-UNIVERSE/airing-go/internal/rules"
	"github.com/G-A-S-UNIVERSE/airing-go/pkg/aitriage"
	"github.com/G-A-S-UNIVERSE/airing-go/pkg/notify"
)

func parseLogLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func main() {
	level := parseLogLevel(os.Getenv("AIRING_LOG_LEVEL"))
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	listenAddr := os.Getenv("AIRING_LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = ":8090"
	}

	bus := eventbus.New(eventbus.DefaultBufferSize)
	lnms := librenms.New(librenms.Config{
		BaseURL: os.Getenv("LIBRENMS_URL"),
		Token:   os.Getenv("LIBRENMS_API_TOKEN"),
	})
	akv := akvorado.New(akvorado.Config{
		BaseURL: os.Getenv("AKVORADO_URL"),
	})
	enr := enricher.New(lnms, akv, 5*time.Second, logger)
	eng := rules.New()
	var notifier notify.Notifier = &slogNotifier{logger: logger}
	var webhookOut notify.Notifier
	if whURL := strings.TrimSpace(os.Getenv("AIRING_NOTIFY_WEBHOOK_URL")); whURL != "" {
		webhookOut = notify.NewWebhook(whURL, os.Getenv("AIRING_NOTIFY_WEBHOOK_TOKEN"))
		logger.Info("webhook notifier enabled")
	}
	aiClient := aitriage.New(aitriage.Config{
		BaseURL: os.Getenv("AIRING_AI_BASE_URL"),
		APIKey:  os.Getenv("AIRING_AI_API_KEY"),
		Model:   os.Getenv("AIRING_AI_MODEL"),
	})
	if aiClient.Enabled() {
		notifier = notify.Multi{
			notifier,
			aitriage.NewNotifier(aiClient, webhookOut, logger),
		}
		logger.Info("ai triage enabled", "model", aiClient.Model())
	} else if webhookOut != nil {
		notifier = notify.Multi{
			notifier,
			webhookOut,
		}
	}

	writeEnabled := strings.EqualFold(strings.TrimSpace(os.Getenv("OLT_WRITE_ENABLED")), "true")
	destructiveWriteEnabled := strings.EqualFold(strings.TrimSpace(os.Getenv("OLT_DESTRUCTIVE_WRITE_ENABLED")), "true")

	olts, err := NewOLTManagerWithOptions(os.Getenv("AIRING_OLTS_JSON"), writeEnabled, destructiveWriteEnabled)
	if err != nil {
		logger.Error("invalid AIRING_OLTS_JSON config", "error", err)
		os.Exit(1)
	}
	if olts.Count() > 0 {
		logger.Info("olt manager initialized",
			"configured_olts", olts.Count(),
			"read_only", !writeEnabled,
			"write_enabled", writeEnabled,
			"destructive_write_enabled", destructiveWriteEnabled,
		)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		bus.Run(ctx, func(wCtx context.Context, ev eventbus.Event) {
			processEvent(wCtx, ev, enr, eng, notifier, logger)
		})
	}()

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           newMux(serverConfig{APIToken: os.Getenv("AIRING_API_TOKEN"), WebhookSecret: os.Getenv("ZABBIX_WEBHOOK_SECRET"), Bus: bus, OLTs: olts, Logger: logger, WriteEnabled: writeEnabled}),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if trapAddr := strings.TrimSpace(os.Getenv("AIRING_SNMP_TRAP_ADDR")); trapAddr != "" {
		whToken := strings.TrimSpace(os.Getenv("AIRING_TRAP_WEBHOOK_TOKEN"))
		if whToken == "" {
			whToken = os.Getenv("AIRING_API_TOKEN")
		}
		tl := zte.NewTrapListener(zte.TrapListenerConfig{
			ListenAddr:   trapAddr,
			Community:    strings.TrimSpace(os.Getenv("AIRING_SNMP_TRAP_COMMUNITY")),
			WebhookURL:   strings.TrimSpace(os.Getenv("AIRING_TRAP_WEBHOOK_URL")),
			WebhookToken: whToken,
			HostToOLTKey: olts.HostMap(),
			Logger:       logger,
		})
		go func() {
			if err := tl.Start(ctx); err != nil {
				logger.Error("snmp trap listener error", "addr", trapAddr, "error", err)
			}
		}()
	}

	go func() {
		logger.Info("airing-go starting", "version", appVersion, "addr", listenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "error", err)
			cancel()
		}
	}()

	<-ctx.Done()
	logger.Info("airing-go shutting down")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("http server shutdown error", "error", err)
	}
	bus.Close()
	<-workerDone
	logger.Info("airing-go stopped")
}
