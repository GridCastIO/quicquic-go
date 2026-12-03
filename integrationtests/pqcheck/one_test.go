//go:build go1.27

package pqcheck

import (
	"crypto/mldsa"
	"fmt"
	"testing"
)

func TestOne(t *testing.T) {
	for _, n := range []int{2, 3} {
		fmt.Println("mldsa87 clientcerts", n, runTicket(t, mldsa.MLDSA87(), n, "clean", ""))
	}
}
