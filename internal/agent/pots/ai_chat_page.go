package pots

import "html/template"

func (v chatView) Text(english, chinese string) string {
	if v.Chinese {
		return chinese
	}
	return english
}

func (v chatView) StatusLabel() string {
	if v.Chinese {
		switch v.Current.Status {
		case "healthy":
			return "运行正常"
		case "monitoring":
			return "监测中"
		case "maintenance":
			return "维护中"
		}
	}
	return v.Current.Status
}

var reportChat = template.Must(template.New("report-chat").Parse(`<!doctype html>
<html lang="{{.Text "en" "zh-CN"}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Text "Delivery assistant · Report delivery" "报表投递助手"}}</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:clamp(1rem,5vh,4rem) 4vw;font:1rem/1.55 system-ui,sans-serif;background:#f4f6f8;color:#24344b}
main{max-width:42rem;margin:auto;padding:clamp(1rem,4vw,2.5rem);background:white;border:1px solid #dce2ea}
header,nav,form{display:flex;align-items:center;flex-wrap:wrap;gap:.5rem}
header{justify-content:space-between}
a,summary{color:#145ca2;text-underline-offset:.2em}
a:focus-visible,summary:focus-visible,button:focus-visible,input:focus-visible{outline:3px solid #155fa9;outline-offset:3px}
h1{margin:1rem 0 0;font-size:clamp(1.35rem,5vw,1.75rem)}
small{display:block;color:#465d76;font-size:.9rem}
section{padding:1rem 1.2rem;margin:1.25rem 0 1rem;background:#edf5fb;border-left:3px solid #246693}
h2,summary,label{font-size:1rem;font-weight:600;margin:0}
p{margin:.35rem 0 0}
button,input{min-height:2.75rem;font:inherit;border:1px solid #879eb4;border-radius:.35rem;padding:.45rem .8rem}
button,summary{cursor:pointer}
button{color:#14558b;background:white}
button:hover{background:#edf5fb}
label{width:100%;margin-top:1rem}
input{min-width:0;flex:1}
.send{background:#145da1;color:white;border-color:#145da1;padding-inline:1.25rem}
.send:hover{background:#114476}
details{margin-top:1rem}
details p{margin-top:.75rem}
nav{margin-top:1.5rem;padding-top:1rem;border-top:1px solid #dce2ea;gap:1rem}
.metrics{display:flex;flex-wrap:wrap;column-gap:.75rem}
.status{text-transform:capitalize;font-weight:600}
</style></head>
<body><main>
<header><a href="/status">← {{.Text "Report delivery" "报表投递"}}</a><small>{{.Text "Queue" "队列"}} RD-{{.Queue}}</small></header>
<h1>{{.Text "Delivery assistant" "报表投递助手"}}</h1>
<small class="metrics"><span class="status">{{.StatusLabel}}</span><span>{{if .Chinese}}本轮送达 {{.Current.Processed}} 份 · 排队中 {{.Current.Queued}} 份{{else}}{{.Current.Processed}} delivered · {{.Current.Queued}} queued{{end}}</span></small>
<section aria-labelledby="topic">
{{if .Latest.Topic}}<h2 id="topic">{{.Latest.Topic}}</h2><p>{{.Latest.Answer}}</p>
{{else}}<h2 id="topic">{{.Text "How can I help?" "想了解哪项投递情况？"}}</h2>
<p>{{.Text "I can check this queue, compare recent intervals or show the batch total." "我可以查询当前队列、对比最近几轮的投递情况，或查看本批次累计送达量。"}}</p>{{end}}
</section>
{{if .Closed}}
<p>{{.Text "This chat has reached its limit. You can still check the status pages below." "本次会话的提问次数已用完。仍可通过下方链接查看投递情况。"}}</p>
{{else}}
<form method="post" action="/status/chat" aria-label="{{.Text "Suggested topics" "快捷查询"}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button name="message" value="status">{{.Text "Status" "状态"}}</button>
<button name="message" value="details">{{.Text "Details" "详情"}}</button>
<button name="message" value="history">{{.Text "History" "历史"}}</button>
<button name="message" value="total">{{.Text "Batch total" "累计送达"}}</button>
{{if .Latest.Topic}}<button name="message" value="again">{{.Text "Check again" "再查一次"}}</button>{{end}}
</form>
<form method="post" action="/status/chat" autocomplete="off">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="message">{{.Text "Ask about report delivery" "查询报表投递情况"}}</label>
<input id="message" type="text" name="message" maxlength="160" required autocomplete="off" spellcheck="false" aria-describedby="hint" placeholder="{{.Text "Queue status?" "还有多少份在排队？"}}">
<button class="send" type="submit">{{.Text "Ask" "提问"}}</button>
<small id="hint">{{.Text "Read only · 160 characters maximum. Leave out personal details and passwords." "仅供查询，最多 160 个字符。请勿输入个人信息或密码。"}}</small>
</form>
{{end}}
{{if (index .Earlier 0).Topic}}
<details><summary>{{.Text "Earlier questions" "之前的提问"}}</summary>{{range .Earlier}}{{if .Topic}}
<p><b>{{.Topic}}</b><br>{{.Answer}}</p>{{end}}{{end}}</details>{{end}}
<nav aria-label="{{.Text "Service status" "服务状态"}}"><a href="/status">{{.Text "Overview" "概览"}}</a><a href="/status/details">{{.Text "Details" "详情"}}</a><a href="/status/history">{{.Text "History" "历史"}}</a></nav>
</main></body></html>`))
