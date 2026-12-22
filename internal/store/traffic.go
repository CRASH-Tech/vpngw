package store

import "time"

// TrafficBucket is the traffic of a minute, an hour or a UTC day: In from
// the clients, Out to them.
type TrafficBucket struct {
	TS  time.Time `json:"ts"`
	In  int64     `json:"in"`
	Out int64     `json:"out"`
}

// TrafficSeries is traffic by minute for the last hour, by hour for 48
// hours and by day for 30 days, oldest first; buckets without traffic are
// zero.
type TrafficSeries struct {
	Minutes []TrafficBucket `json:"minutes"`
	Hours   []TrafficBucket `json:"hours"`
	Days    []TrafficBucket `json:"days"`
}

// Series lengths.
const (
	SeriesMinutes = 60
	SeriesHours   = 48
	SeriesDays    = 30
)

// TrafficSeriesOf returns the series of a user, or of every user of this
// node when userID is 0.
func (s *Store) TrafficSeriesOf(userID int64, now time.Time) (TrafficSeries, error) {
	fetch := s.TrafficAll
	if userID != 0 {
		fetch = func(bucket string, since time.Time) ([]TrafficPoint, error) { return s.Traffic(userID, bucket, since) }
	}
	var out TrafficSeries
	for _, x := range []struct {
		bucket string
		n      int
		dst    *[]TrafficBucket
	}{{"min", SeriesMinutes, &out.Minutes}, {"hour", SeriesHours, &out.Hours}, {"day", SeriesDays, &out.Days}} {
		since := FillSeries(nil, x.bucket, x.n, now)[0].TS
		ps, err := fetch(x.bucket, since)
		if err != nil {
			return TrafficSeries{}, err
		}
		*x.dst = FillSeries(ps, x.bucket, x.n, now)
	}
	return out, nil
}

// FillSeries puts points into the last n buckets ("min", "hour" or "day")
// up to now. Minutes end with the last whole one (the current minute is
// written once a minute, so it would read as a drop); hours and days with
// the current one.
func FillSeries(points []TrafficPoint, bucket string, n int, now time.Time) []TrafficBucket {
	byTS := map[int64]TrafficPoint{}
	for _, p := range points {
		byTS[p.TS.Unix()] = p
	}
	at := func(i int) time.Time { // i: 0 the last bucket, 1 the one before …
		switch bucket {
		case "min":
			return now.Truncate(time.Minute).Add(-time.Duration(i+1) * time.Minute)
		case "hour":
			return now.Truncate(time.Hour).Add(-time.Duration(i) * time.Hour)
		}
		y, mo, d := now.UTC().Date()
		return time.Date(y, mo, d, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -i)
	}
	out := make([]TrafficBucket, n)
	for i := range n {
		ts := at(n - 1 - i)
		p := byTS[ts.Unix()]
		out[i] = TrafficBucket{TS: ts.UTC(), In: p.RX, Out: p.TX}
	}
	return out
}

// AddSeries adds b's buckets to a's (the same times; a may be empty).
func AddSeries(a, b TrafficSeries) TrafficSeries {
	add := func(x, y []TrafficBucket) []TrafficBucket {
		if len(x) == 0 {
			return append([]TrafficBucket(nil), y...)
		}
		for i := range x {
			if i < len(y) {
				x[i].In += y[i].In
				x[i].Out += y[i].Out
			}
		}
		return x
	}
	return TrafficSeries{Minutes: add(a.Minutes, b.Minutes), Hours: add(a.Hours, b.Hours), Days: add(a.Days, b.Days)}
}
