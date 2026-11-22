package job

import (
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/dbtest"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/iperf"
)

func saveSetting(t *testing.T, key, value string) {
	t.Helper()
	row := model.Setting{Key: key, Value: value}
	if err := database.GetDB().Where("key = ?", key).Assign(row).FirstOrCreate(&row).Error; err != nil {
		t.Fatal(err)
	}
}

func TestIperfJobFollowsSettings(t *testing.T) {
	if _, err := exec.LookPath("iperf3"); err != nil {
		t.Skip("iperf3 is not installed")
	}
	dbtest.InitDB(t, filepath.Join(t.TempDir(), "x-ui.db"))
	t.Cleanup(iperf.GetServer().Stop)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	job := NewIperfJob()
	job.Run()
	if iperf.GetServer().State().Running {
		t.Fatal("iperf server started although the setting is off by default")
	}

	saveSetting(t, "iperfEnable", "true")
	saveSetting(t, "iperfPort", strconv.Itoa(port))
	job.Run()
	deadline := time.Now().Add(3 * time.Second)
	for !iperf.GetServer().State().Running && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if st := iperf.GetServer().State(); !st.Running || st.Port != port {
		t.Fatalf("state = %+v, want running on %d", st, port)
	}

	saveSetting(t, "iperfEnable", "false")
	job.Run()
	if iperf.GetServer().State().Running {
		t.Fatal("iperf server kept running after the setting was turned off")
	}
}
