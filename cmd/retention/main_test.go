package main

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOptions(t *testing.T) {
	for _, v := range [][2]int{{-1, 1}, {0, 10}, {math.MaxInt, 1}, {1, 0}, {1, 1001}} {
		require.Error(t, validateOptions(v[0], v[1]))
	}
	require.NoError(t, validateOptions(1, 1000))
	for _, value := range []string{"", "730d", "0", "-1"} {
		t.Setenv("RETENTION_DAYS", value)
		require.ErrorContains(t, run(), "RETENTION_DAYS")
	}
	require.Error(t, printReport(struct{}{}, 1))
}
