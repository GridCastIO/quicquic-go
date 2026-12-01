//go:build ordinarycost && linux && (amd64 || arm64)

package quic

import (
	"errors"
	"os"
	"regexp"
	"runtime"
	"strconv"
)

// The Linux profiles grant through the public API. On Linux amd64 public admission is open;
// on Linux arm64 public admission remains closed until Q2, so ConfigureMultipathIOV1 refuses.
var ordinaryCostHost = func() ordinaryCostPlatformProfile {
	switch runtime.GOARCH {
	case "amd64":
		return ordinaryCostLinuxAMD64
	case "arm64":
		return ordinaryCostLinuxARM64
	default:
		panic("unsupported Linux ordinary-cost architecture: " + runtime.GOARCH)
	}
}()

func ordinaryCostGrant(tr *Transport) error {
	return tr.ConfigureMultipathIOV1(ordinaryCostWriteBudget)
}

const ordinaryCostRSSSource = "/proc/self/status VmHWM"

var ordinaryCostHWM = regexp.MustCompile(`VmHWM:\s+(\d+) kB`)

// ordinaryCostPeakRSS reads VmHWM, in kB. getrusage's ru_maxrss would also be kB here, but
// Linux carries it across execve, so a role launched from the Python driver would report
// the driver's high-water mark.
func ordinaryCostPeakRSS() (ordinaryCostMetric, error) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return ordinaryCostMetric{}, err
	}
	match := ordinaryCostHWM.FindSubmatch(status)
	if match == nil {
		return ordinaryCostMetric{}, errors.New("no VmHWM")
	}
	kb, err := strconv.ParseUint(string(match[1]), 10, 64)
	if err != nil {
		return ordinaryCostMetric{}, err
	}
	return ordinaryCostRSSMetric(kb, "kB", ordinaryCostRSSSource)
}
