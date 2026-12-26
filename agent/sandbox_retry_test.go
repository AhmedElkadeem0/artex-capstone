package agent

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// fakeRetryRunner fails its first failN Exec calls with errEach, then succeeds.
// It records how many times Exec was called so a test can assert the retry count.
type fakeRetryRunner struct {
	failN   int
	errEach error
	calls   int
}

func (f *fakeRetryRunner) Exec(_ context.Context, _ string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	f.calls++
	if f.calls <= f.failN {
		return sandbox.ExecResponse{}, f.errEach
	}
	return sandbox.ExecResponse{ExitCode: 0}, nil
}

func (f *fakeRetryRunner) CancelExec(_ context.Context, _, _ string) error { return nil }

// withFastRetryBackoff shrinks the per-attempt backoff so retry tests do not
// actually sleep seconds, restoring it afterwards.
func withFastRetryBackoff(t *testing.T) {
	t.Helper()
	prev := sandboxExecRetryBaseDelay
	sandboxExecRetryBaseDelay = time.Millisecond
	t.Cleanup(func() { sandboxExecRetryBaseDelay = prev })
}

func TestExecWithUnavailableRetry_RecoversAfterTransientFailures(t *testing.T) {
	withFastRetryBackoff(t)
	// Mimic the live failure: the runner is briefly unavailable (HTTP 500 wrapping
	// ErrRunnerUnavailable, as a sandbox-ensure error arrives) twice, then recovers.
	runner := &fakeRetryRunner{
		failN:   2,
		errEach: fmt.Errorf("HTTP 500: create container artex-egress-1: %w", sandbox.ErrRunnerUnavailable),
	}
	ex := &SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner}

	resp, err := ex.execWithUnavailableRetry(context.Background(), "1", sandbox.ExecRequest{})
	if err != nil {
		t.Fatalf("expected success after transient failures, got err: %v", err)
	}
	if resp.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d", resp.ExitCode)
	}
	// 2 failed attempts + 1 success == 3 calls (== default attempts cap, recovered
	// on the last allowed try). Proves it did not pause on the first failure.
	if runner.calls != 3 {
		t.Fatalf("expected 3 Exec calls (2 retries then success), got %d", runner.calls)
	}
}

func TestExecWithUnavailableRetry_GivesUpAfterCap(t *testing.T) {
	withFastRetryBackoff(t)
	runner := &fakeRetryRunner{
		failN:   99, // never recovers
		errEach: fmt.Errorf("HTTP 500: %w", sandbox.ErrRunnerUnavailable),
	}
	ex := &SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner}

	_, err := ex.execWithUnavailableRetry(context.Background(), "1", sandbox.ExecRequest{})
	if err == nil || !sandbox.IsUnavailable(err) {
		t.Fatalf("expected an unavailable error after the cap, got: %v", err)
	}
	if runner.calls != sandboxExecRetryAttempts {
		t.Fatalf("expected exactly %d attempts, got %d", sandboxExecRetryAttempts, runner.calls)
	}
}

func TestExecWithUnavailableRetry_DoesNotRetryOrdinaryError(t *testing.T) {
	withFastRetryBackoff(t)
	boom := errors.New("command exited non-zero")
	runner := &fakeRetryRunner{failN: 99, errEach: boom}
	ex := &SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner}

	_, err := ex.execWithUnavailableRetry(context.Background(), "1", sandbox.ExecRequest{})
	if !errors.Is(err, boom) {
		t.Fatalf("expected the original error, got: %v", err)
	}
	// A real command failure is not an availability problem: no retry.
	if runner.calls != 1 {
		t.Fatalf("expected exactly 1 attempt for a non-unavailable error, got %d", runner.calls)
	}
}

func TestExecWithUnavailableRetry_StopsOnContextCancel(t *testing.T) {
	withFastRetryBackoff(t)
	runner := &fakeRetryRunner{
		failN:   99,
		errEach: fmt.Errorf("HTTP 500: %w", sandbox.ErrRunnerUnavailable),
	}
	ex := &SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled: a cancelled run must not be retried

	_, err := ex.execWithUnavailableRetry(ctx, "1", sandbox.ExecRequest{})
	if err == nil {
		t.Fatalf("expected an error when context is cancelled")
	}
	if runner.calls != 1 {
		t.Fatalf("expected 1 attempt (no retry under cancellation), got %d", runner.calls)
	}
}

func TestExecWithUnavailableRetry_AttemptsEnvOverride(t *testing.T) {
	withFastRetryBackoff(t)
	t.Setenv("ARTEX_SANDBOX_RETRY_ATTEMPTS", "5")
	runner := &fakeRetryRunner{
		failN:   99,
		errEach: fmt.Errorf("HTTP 500: %w", sandbox.ErrRunnerUnavailable),
	}
	ex := &SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner}

	_, _ = ex.execWithUnavailableRetry(context.Background(), "1", sandbox.ExecRequest{})
	if runner.calls != 5 {
		t.Fatalf("expected 5 attempts from env override, got %d", runner.calls)
	}
}
