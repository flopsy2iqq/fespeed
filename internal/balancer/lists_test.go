package balancer

import "testing"

func TestIsCDN(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"steamcontent.com", true},
		{"cache1-fra1.steamcontent.com", true},
		{"STEAMCONTENT.COM.", true},
		{"steampipe.akamaized.net", true},
		{"notsteamcontent.com", false},
		{"store.steampowered.com", false},
		{"download.epicgames.com", true},
		{"login.epicgames.com", false},
		{"epicgames.com", false},
		{"cloudflare.epicgamescdn.com", true},
		{"rr3---sn-abcd.googlevideo.com", true},
		{"www.youtube.com", false},
		{"au.download.windowsupdate.com", true},
		{"tlu.dl.delivery.mp.microsoft.com", true},
		{"login.microsoftonline.com", false},
		{"www.microsoft.com", false},
		{"level3.blizzard.com", true},
		{"eu.cdn.blizzard.com", true},
		{"account.blizzard.com", false},
		{"battle.net", false},
		{"lol.secure.dyn.riotcdn.net", true},
		{"auth.riotgames.com", false},
		{"", false},
		{"1.2.3.4", false},
		{"com", false},
	}
	for _, c := range cases {
		if got := IsCDN(c.host); got != c.want {
			t.Errorf("IsCDN(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestIsSensitiveSite(t *testing.T) {
	cases := []struct {
		key  string
		want bool
	}{
		{"gosuslugi.ru", true},
		{"sberbank.ru", true},
		{"sber.ru", true},
		{"tbank.ru", true},
		{"vtb.ru", true},
		{"alfabank.ru", true},
		{"hcaptcha.com", true},
		{"recaptcha.net", true},
		{"cloudflare.com", true},
		{"SBERBANK.RU", true},
		{"esia.gosuslugi.ru", false}, // keys are eTLD+1: exact match only
		{"example.com", false},
		{"203.0.113.0/24", false},
		{"", false},
	}
	for _, c := range cases {
		if got := IsSensitiveSite(c.key); got != c.want {
			t.Errorf("IsSensitiveSite(%q) = %v, want %v", c.key, got, c.want)
		}
	}
}

func TestParseList(t *testing.T) {
	got := parseList("# comment\n\n  Foo.COM  # trailing\r\n*.bar.com\n.baz.org.\n")
	want := []string{"foo.com", "bar.com", "baz.org"}
	if len(got) != len(want) {
		t.Fatalf("parseList: got %v, want %v", got, want)
	}
	for _, w := range want {
		if _, ok := got[w]; !ok {
			t.Errorf("parseList: missing %q in %v", w, got)
		}
	}
}
