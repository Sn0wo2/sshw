package logging

import (
	"log/slog"
	"os"

	"github.com/Sn0wo2/caelum"
)

type sink interface {
	Error(string, ...caelum.Field) error
	Warn(string, ...caelum.Field) error
	Info(string, ...caelum.Field) error
}

var fallbackLogger = slog.New(slog.NewTextHandler(os.Stderr, nil))

var Logger sink = newLogger()

func newLogger() sink {
	formatter := caelum.DefaultFormatter()
	formatter.ShowPath = false
	cfg := caelum.DefaultConfig()
	cfg.Writer = os.Stderr
	cfg.DisableCaller = true
	cfg.Stacktrace = []caelum.Level{}
	cfg.Writers[0].Compact = &formatter
	cfg.Writers[0].Stacktrace = []caelum.Level{}
	logger, err := caelum.New(cfg)
	if err != nil {
		fallbackLogger.Error("logger initialization failed", "error", err)
		return fallback{}
	}
	return logger
}

type fallback struct{}

func (fallback) Error(message string, fields ...caelum.Field) error {
	fallbackLogger.Error(message, attrs(fields)...)
	return nil
}

func (fallback) Warn(message string, fields ...caelum.Field) error {
	fallbackLogger.Warn(message, attrs(fields)...)
	return nil
}

func (fallback) Info(message string, fields ...caelum.Field) error {
	fallbackLogger.Info(message, attrs(fields)...)
	return nil
}

func attrs(fields []caelum.Field) []any {
	result := make([]any, 0, len(fields)*2)
	for _, field := range fields {
		result = append(result, field.Key, field.Value)
	}
	return result
}
