package admin

import (
	"time"

	"vpngw/internal/store"
)

// series fills the last n buckets of step (an hour, or a UTC day), the
// current one last; buckets without traffic are zero.
func series(points []store.TrafficPoint, n int, step time.Duration, now time.Time) []store.TrafficPoint {
	byTS := map[int64]store.TrafficPoint{}
	for _, p := range points {
		byTS[p.TS.Unix()] = p
	}
	var start time.Time
	if step == time.Hour {
		start = now.Truncate(time.Hour).Add(-time.Duration(n-1) * time.Hour)
	} else {
		y, mo, d := now.UTC().Date()
		start = time.Date(y, mo, d, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(n - 1))
	}
	vals := make([]store.TrafficPoint, n)
	for i := range n {
		ts := start.Add(time.Duration(i) * step)
		if step != time.Hour {
			ts = start.AddDate(0, 0, i)
		}
		vals[i] = byTS[ts.Unix()]
		vals[i].TS = ts
	}
	return vals
}
