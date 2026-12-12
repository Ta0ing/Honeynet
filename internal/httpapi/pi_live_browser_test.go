//go:build pi_live && operations_integration

package httpapi

import (
	"encoding/json"
	"os"
	"testing"

	aimodule "github.com/honeynet/honeynet/internal/ai"
)

// The live browser variant uses the dedicated loopback runtime and the same
// synthetic console fixture. Check the exact payload before each model call.
func TestPiLiveBrowser(t *testing.T) {
	checkPiBrowser(t, runOperationsBrowser, map[string]any{
		"objective": "shift",
		"alerts":    map[string]int{"待确认告警": 3, "其中高危和紧急": 1, "其中已满一小时": 1},
		"coverage": map[string]int{
			"纳管节点": 3, "运行已核实节点": 1, "无运行目标节点": 1, "运行待核实节点": 1, "未就绪蜜饵": 1,
			"仅本机监听实例": 1, "通配监听实例": 0, "指定 IP 监听实例": 0, "监听地址不明实例": 0, "运行待核实实例": 1,
			"授权业务 IP（去重）": 0,
		},
		"delivery": map[string]int{
			"纳管节点": 3, "缺少有效投递数据节点": 2, "需关注节点（去重）": 0, "本地写入失败节点": 0,
			"高水位节点": 0, "连续上传失败节点": 0, "预计五分钟内到高水位节点": 0,
			"预测到期待复核节点": 0, "已报告的排队事件": 0,
		},
	})
}

// A real Agent and three active services. The dedicated Pi provider must
// still see only the same count schema as a console without interactions.
func TestPiLiveInteractionBrowser(t *testing.T) {
	checkPiBrowser(t, runInteractionBrowser, map[string]any{
		"objective": "shift",
		"alerts":    map[string]int{"待确认告警": 0, "其中高危和紧急": 0, "其中已满一小时": 0},
		"coverage": map[string]int{
			"纳管节点": 1, "运行已核实节点": 1, "无运行目标节点": 0, "运行待核实节点": 0, "未就绪蜜饵": 0,
			"仅本机监听实例": 3, "通配监听实例": 0, "指定 IP 监听实例": 0, "监听地址不明实例": 0, "运行待核实实例": 0,
			"授权业务 IP（去重）": 0,
		},
		"delivery": map[string]int{
			"纳管节点": 1, "缺少有效投递数据节点": 0, "需关注节点（去重）": 0, "本地写入失败节点": 0,
			"高水位节点": 0, "连续上传失败节点": 0, "预计五分钟内到高水位节点": 0,
			"预测到期待复核节点": 0, "已报告的排队事件": 0,
		},
	})
}

func checkPiBrowser(t *testing.T, run func(*testing.T, *aimodule.Runtime), counts map[string]any) {
	t.Helper()
	model := os.Getenv("PI_LIVE_MODEL")
	expected := make(chan string, 2)
	expected <- `{"objective":"shift"}`
	evidence, err := json.Marshal(counts)
	if err != nil {
		t.Fatal(err)
	}
	expected <- string(evidence)
	relay := piLiveRelay(t, model, expected)
	defer relay.Close()
	run(t, piLiveProvider(t, relay, model))
	if len(expected) != 0 {
		t.Fatal("missing live model call")
	}
}
