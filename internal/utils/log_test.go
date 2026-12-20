package utils

import (
	"bytes"
	"log"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Keep these tests sequential: SetLogTimeFormat changes the standard logger.
func captureLogger(t *testing.T) (*defaultLogger, *bytes.Buffer) {
	t.Helper()
	writer, flags := log.Writer(), log.Flags()
	t.Cleanup(func() {
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	b := &bytes.Buffer{}
	log.SetOutput(b)
	return &defaultLogger{logLevel: LogLevelNothing}, b
}

func TestLogLevelNothing(t *testing.T) {
	logger, b := captureLogger(t)

	logger.SetLogLevel(LogLevelDebug)
	require.True(t, logger.Debug())
	logger.SetLogLevel(LogLevelNothing)
	logger.Debugf("debug")
	logger.Infof("info")
	logger.Errorf("err")
	require.Empty(t, b.String())
}

func TestLogLevelError(t *testing.T) {
	logger, b := captureLogger(t)

	logger.SetLogLevel(LogLevelError)
	logger.Debugf("debug")
	logger.Infof("info")
	logger.Errorf("err")
	require.Contains(t, b.String(), "err\n")
	require.NotContains(t, b.String(), "info")
	require.NotContains(t, b.String(), "debug")
}

func TestLogLevelInfo(t *testing.T) {
	logger, b := captureLogger(t)

	logger.SetLogLevel(LogLevelInfo)
	logger.Debugf("debug")
	logger.Infof("info")
	logger.Errorf("err")
	require.Contains(t, b.String(), "err\n")
	require.Contains(t, b.String(), "info\n")
	require.NotContains(t, b.String(), "debug")
}

func TestLogLevelDebug(t *testing.T) {
	logger, b := captureLogger(t)

	require.False(t, logger.Debug())
	logger.SetLogLevel(LogLevelDebug)
	require.True(t, logger.Debug())
	logger.Debugf("debug")
	logger.Infof("info")
	logger.Errorf("err")
	require.Contains(t, b.String(), "err\n")
	require.Contains(t, b.String(), "info\n")
	require.Contains(t, b.String(), "debug\n")
}

func TestNoTimestampWithEmptyFormat(t *testing.T) {
	for _, initial := range []string{"standard", "custom"} {
		t.Run(initial, func(t *testing.T) {
			logger, b := captureLogger(t)
			logger.SetLogLevel(LogLevelDebug)
			log.SetFlags(log.LstdFlags)
			if initial == "custom" {
				logger.SetLogTimeFormat("2006")
				logger.Debugf("debug")
				require.Regexp(t, `^[0-9]{4} debug\n$`, b.String())
				b.Reset()
			}

			logger.SetLogTimeFormat("")
			logger.Debugf("debug")
			require.Equal(t, "debug\n", b.String())
		})
	}
}

func TestAddTimestamp(t *testing.T) {
	logger, b := captureLogger(t)

	format := "Jan 2, 2006"
	logger.SetLogTimeFormat(format)
	logger.SetLogLevel(LogLevelInfo)
	logger.Infof("info")
	timestamp := b.String()[:b.Len()-6]
	parsedTime, err := time.ParseInLocation(format, timestamp, time.Local)
	require.NoError(t, err)
	require.WithinDuration(t, time.Now(), parsedTime, 25*time.Hour)
}

func TestLogAddPrefixes(t *testing.T) {
	logger, b := captureLogger(t)

	logger.SetLogLevel(LogLevelDebug)

	// single prefix
	prefixLogger := logger.WithPrefix("prefix")
	prefixLogger.Debugf("debug1")
	require.Contains(t, b.String(), "prefix")
	require.Contains(t, b.String(), "debug1")

	// multiple prefixes
	b.Reset()
	prefixLogger1 := logger.WithPrefix("prefix1")
	prefixLogger2 := prefixLogger1.WithPrefix("prefix2")
	prefixLogger2.Debugf("debug2")
	require.Contains(t, b.String(), "prefix1")
	require.Contains(t, b.String(), "prefix2")
	require.Contains(t, b.String(), "debug2")
}

func TestLogLevelFromEnv(t *testing.T) {
	testCases := []struct {
		envValue string
		expected LogLevel
	}{
		{"DEBUG", LogLevelDebug},
		{"debug", LogLevelDebug},
		{"INFO", LogLevelInfo},
		{"ERROR", LogLevelError},
	}

	for _, tc := range testCases {
		t.Setenv(logEnv, tc.envValue)
		require.Equal(t, tc.expected, readLoggingEnv())
	}

	// invalid values
	t.Setenv(logEnv, "")
	require.Equal(t, LogLevelNothing, readLoggingEnv())
	t.Setenv(logEnv, "asdf")
	require.Equal(t, LogLevelNothing, readLoggingEnv())
}
