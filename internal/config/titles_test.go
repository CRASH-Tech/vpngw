package config

import "testing"

func TestSettingTitlesAndSections(t *testing.T) {
	ids := map[string]bool{}
	for _, s := range Sections {
		ids[s.ID] = true
	}
	for i := range Defs {
		d := &Defs[i]
		if _, ok := titles[d.Key]; !ok {
			t.Errorf("%s has no title", d.Key)
		}
		if !ids[d.Section()] {
			t.Errorf("%s: group %q has no section", d.Key, d.Group)
		}
	}
}
