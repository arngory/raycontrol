package naive_test

import (
	"testing"

	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/memlimit"
	"github.com/arngory/raycontrol/internal/naive"
)

// naive's budget for its tunnels in a data unit as rayctl apply sizes it
// (deploy.MemoryOf, MemoryHigh 7/8 of MemoryMax): half of what the less of
// memory.high and 15/16 of memory.max, that is 7/8 of MemoryMax, leaves
// past the process's own 24 MiB, and a user's fair share an eighth of it
// at least. 464 MiB is the bench's VM of 512 (test/vm/pressure.sh -memory
// 512): 44 MiB, was 56.
func TestMemoryBudgetUnits(t *testing.T) {
	for _, c := range []struct {
		host, budget, share int64 // MiB, KiB, KiB
	}{
		{464, 45056, 5632}, {512, 47923, 5990}, {1024, 128204, 16025}, {4096, 718848, 89856},
	} {
		unit := deploy.MemoryOf(c.host << 20).Unit
		l := memlimit.Limits{Max: unit, High: deploy.MemoryHigh(unit), MemTotal: c.host << 20}
		b := naive.MemoryBudget(l)
		if b != (deploy.MemoryHigh(unit)-24<<20)/2 || b>>10 != c.budget || b/8>>10 != c.share {
			t.Errorf("host %d MiB, unit %.1f MiB: budget %d KiB (%d KiB a share), want %d KiB and %d KiB",
				c.host, float64(unit)/(1<<20), b>>10, b/8>>10, c.budget, c.share)
		}
	}
}
