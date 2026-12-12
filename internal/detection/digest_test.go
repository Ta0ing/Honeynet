package detection

import "testing"

func TestDigestTracksContentWithoutChangingMatchOrder(t *testing.T) {
	rules := []Rule{{ID: "second", Key: "b", Revision: 9}, {ID: "first", Key: "a", Revision: 1}}
	digest := Digest(rules)
	if rules[0].ID != "second" || digest != Digest([]Rule{rules[1], rules[0]}) || Digest(nil) != Digest([]Rule{}) {
		t.Fatal("digest depends on input order or mutates matching order")
	}
	if digest == Digest(rules[:1]) {
		t.Fatal("deleting a lower-revision rule left digest unchanged")
	}
	rules[1].Patterns = []Pattern{{Value: "changed"}}
	if digest == Digest(rules) {
		t.Fatal("rule content change left digest unchanged")
	}
}
