package node

import (
	"context"
	"errors"

	"github.com/arngory/raycontrol/internal/store"
)

const settingSpeedAdapt = "speed_adapt"

// SpeedAdapt reports whether the node helps its clients adapt to their
// channel (rayctl speed adapt, spec/speed-v1.md §3.1): its ceilings and the
// probe in the subscription, the finer buckets of mbps in reports. Off by
// default; off, the subscription is as it was.
func SpeedAdapt(ctx context.Context, st *store.Store) (bool, error) {
	v, err := st.GetSetting(ctx, settingSpeedAdapt)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil && string(v) == "1", err
}

// SetSpeedAdapt turns it on or off.
func SetSpeedAdapt(ctx context.Context, st *store.Store, on bool) error {
	if !on {
		return st.DeleteSetting(ctx, settingSpeedAdapt)
	}
	return st.SetSetting(ctx, settingSpeedAdapt, []byte("1"))
}
