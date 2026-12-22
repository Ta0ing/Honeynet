<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Servlet Diagnostic Console · JSP Management Gate</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:#0d1117;color:#c9d1d9;font-family:ui-monospace,"SFMono-Regular",Consolas,"Liberation Mono",monospace;display:flex;align-items:center;justify-content:center;padding:20px 14px}
.term{width:min(480px,100%);background:#161b22;border:1px solid #30363d;border-radius:8px;overflow:hidden;box-shadow:0 18px 42px rgba(0,0,0,.55)}
.bar{background:#21262d;border-bottom:1px solid #30363d;padding:10px 16px;display:flex;justify-content:space-between;align-items:center;font-size:12px}
.dots{display:flex;gap:6px}
.dots i{width:10px;height:10px;border-radius:50%;display:inline-block}
.body{padding:24px 26px}
.body h1{margin:0 0 6px;font-size:17px;color:#58a6ff}
.body p{margin:0 0 16px;font-size:12px;color:#8b949e;line-height:1.5}
.env{background:#0d1117;border:1px solid #21262d;border-radius:5px;padding:10px 12px;font-size:11.5px;color:#7ee787;margin-bottom:18px;line-height:1.6}
.fld{margin-bottom:13px}
.fld label{display:block;font-size:12px;color:#c9d1d9;margin-bottom:5px}
.fld input{width:100%;height:36px;background:#0d1117;border:1px solid #30363d;border-radius:5px;padding:0 10px;color:#f0f6fc;font-family:inherit;font-size:13px;outline:none}
.fld input:focus{border-color:#58a6ff}
.btn{width:100%;height:38px;border:0;border-radius:5px;background:#238636;color:#fff;font-family:inherit;font-size:13px;font-weight:700;cursor:pointer;margin-top:4px}
.btn:hover{background:#2ea043}
</style>
</head>
<body>
<main class="term">
  <div class="bar">
    <div class="dots"><i style="background:#f85149"></i><i style="background:#d29922"></i><i style="background:#3fb950"></i></div>
    <span>JSP Diagnostic Utility · Servlet Container</span>
  </div>
  <div class="body">
    <h1>Servlet Management Gate</h1>
    <p>Authentication is required to inspect JVM runtime metrics, filesystem descriptors, and JDBC pools.</p>
    <div class="env">
      JDK: OpenJDK 11.0.24 · Container: Apache Tomcat 9.0.93<br>
      Heap: 312 MB / 2048 MB · Context: /
    </div>
    <form method="post" action="/login">
      <!--HONEYNET_AUTH_NOTICE-->
      <div class="fld">
        <label for="u">Operator ID</label>
        <input id="u" name="username" type="text" value="admin" autocomplete="username" required>
      </div>
      <div class="fld">
        <label for="p">Access Password</label>
        <input id="p" name="password" type="password" placeholder="Enter servlet access password" autocomplete="current-password" required>
      </div>
      <button class="btn" type="submit">Authenticate Session</button>
    </form>
  </div>
</main>
</body>
</html>
