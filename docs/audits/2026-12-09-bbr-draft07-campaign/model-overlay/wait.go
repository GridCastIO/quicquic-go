package model

import "time"

// QueueWait returns how long a packet admitted at `at` waits in the bottleneck
// FIFO before its own service starts: the backlog ahead of it, in time. Call it
// after Advance(at) and before Admit(at). This read-only accessor is a #1809
// measurement overlay for the local relay; it does not change model behavior.
func QueueWait(q *Queue, at time.Duration) time.Duration { return max(0, q.lastFinish-at) }
