package linux

import (
	"testing"
)

func TestCronCommandsWithEqualsAndSpecialSchedulesAreNotDropped(t *testing.T) {
	raw := "# comment\nSHELL = /bin/sh\nPATH=/usr/bin:/bin\n* * * * * root MODE=x /usr/bin/tool --arg=y\n@reboot root /usr/bin/tool --arg=y\n@daily root /usr/bin/true\n"
	records := parseCron("etc/crontab", raw, "")
	if len(records) != 3 || records[0].User != "root" || records[0].Command != "MODE=x /usr/bin/tool --arg=y" || records[1].Schedule != "@reboot" || records[1].User != "root" || records[1].Command != "/usr/bin/tool --arg=y" {
		t.Fatalf("cron records dropped or misattributed: %+v", records)
	}
	records = parseCron("var/spool/cron/crontabs/demo", "@reboot /usr/bin/tool --arg=y\n* * * * * MODE=x /usr/bin/tool\n", "demo")
	if len(records) != 2 || records[0].User != "demo" || records[0].Command != "/usr/bin/tool --arg=y" || records[1].Command != "MODE=x /usr/bin/tool" {
		t.Fatalf("user cron misattributed: %+v", records)
	}
}

func TestCronMalformedSystemEntriesAreNotUserCommands(t *testing.T) {
	records := parseCron("etc/crontab", "* * * * * only-user\n@reboot only-user\n@unknown root /usr/bin/true\n", "")
	if len(records) != 0 {
		t.Fatalf("malformed schedule invented execution: %+v", records)
	}
}
