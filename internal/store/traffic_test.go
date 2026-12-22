package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestFillSeries(t *testing.T) {
	now := time.Date(2026, 12, 21, 15, 30, 20, 0, time.UTC)
	got := FillSeries([]TrafficPoint{{TS: time.Date(2026, 12, 21, 13, 0, 0, 0, time.UTC), RX: 5, TX: 7}}, "hour", 48, now)
	if len(got) != 48 || !got[47].TS.Equal(time.Date(2026, 12, 21, 15, 0, 0, 0, time.UTC)) || got[45].In != 5 || got[45].Out != 7 || got[46].In != 0 {
		t.Fatalf("hours: last %v, [45] %+v", got[47].TS, got[45])
	}
	days := FillSeries([]TrafficPoint{{TS: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), TX: 9}}, "day", 30, now)
	if len(days) != 30 || days[28].Out != 9 || !days[29].TS.Equal(time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("days: %+v %+v", days[28], days[29])
	}
	mins := FillSeries([]TrafficPoint{{TS: time.Date(2026, 12, 21, 15, 29, 0, 0, time.UTC), RX: 3}}, "min", 60, now)
	if len(mins) != 60 || !mins[59].TS.Equal(time.Date(2026, 12, 21, 15, 29, 0, 0, time.UTC)) || mins[59].In != 3 || !mins[0].TS.Equal(time.Date(2026, 12, 21, 14, 30, 0, 0, time.UTC)) {
		t.Fatalf("minutes: first %v, last %+v", mins[0].TS, mins[59])
	}
}

func TestTrafficSeriesOf(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	if err := st.AddTraffic(7, now.Add(-time.Minute), 100, 200); err != nil {
		t.Fatal(err)
	}
	if err := st.AddTraffic(8, now.Add(-time.Minute), 1, 2); err != nil {
		t.Fatal(err)
	}
	s, err := st.TrafficSeriesOf(7, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Minutes) != SeriesMinutes || s.Minutes[59].In != 100 || s.Minutes[59].Out != 200 {
		t.Fatalf("minutes: %+v", s.Minutes[59])
	}
	var h int64
	for _, b := range s.Hours {
		h += b.Out
	}
	if h != 200 || s.Days[29].Out+s.Days[28].Out != 200 {
		t.Fatalf("hours %d, days %+v %+v", h, s.Days[28], s.Days[29])
	}
	all, _ := st.TrafficSeriesOf(0, now)
	if all.Minutes[59].In != 101 {
		t.Fatalf("all users: %+v", all.Minutes[59])
	}
	sum := AddSeries(AddSeries(TrafficSeries{}, s), all)
	if sum.Minutes[59].In != 201 || s.Minutes[59].In != 100 {
		t.Fatalf("sum %+v, s changed %+v", sum.Minutes[59], s.Minutes[59])
	}
}
