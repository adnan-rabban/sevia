#!/usr/bin/env node
/**
 * Zero-dependency ReDoS, backtracking, and parser exhaustion fuzz suite across all 5 guards.
 * Exercises every RED_FLAG_RULES and ENTRY_POINT_PATTERNS regex plus end-to-end buildInventory()
 * against ~4 KB pathological single-line/multi-line inputs, overlong lines, and nested structures.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);

// Generous ceilings prevent CI flake on slow VMs or GC pauses while catching quadratic/exponential stalls.
const SINGLE_REGEX_BUDGET_MS = 100;
const PARSER_BATCH_BUDGET_MS = 350;
const INVENTORY_BUDGET_MS = 2500;
const OVERLONG_LINE_BUDGET_MS = 500;

const GUARDS = [
  { name: "web", path: path.join(ROOT, "skills", "sevia-web-security", "scripts", "audit-guard.cjs") },
  { name: "mobile", path: path.join(ROOT, "skills", "sevia-mobile-security", "scripts", "mobile-guard.cjs") },
  { name: "desktop", path: path.join(ROOT, "skills", "sevia-desktop-security", "scripts", "desktop-guard.cjs") },
  { name: "cloud", path: path.join(ROOT, "skills", "sevia-cloud-security", "scripts", "cloud-guard.cjs") },
  { name: "data", path: path.join(ROOT, "skills", "sevia-data-security", "scripts", "data-guard.cjs") },
];

function buildRegexProbes() {
  const N = 3900;
  return [
    { name: "spaces_prefix", text: "a" + " ".repeat(N) + "!" },
    { name: "slashes_quotes", text: "'".repeat(950) + "/".repeat(950) + '"'.repeat(950) + "\\".repeat(950) },
    { name: "ident_assign_chain", text: "const JWT_SECRET = " + "a_".repeat(1800) + "!" },
    { name: "env_fallback_chain", text: "process.env.JWT_SECRET " + "|| ".repeat(1200) + "x" },
    { name: "redirect_chain", text: "res.redirect(" + "req.query.".repeat(350) + "x" },
    { name: "fs_join_chain", text: "fs.readFileSync(path.join(" + "'a', ".repeat(750) + "x" },
    { name: "exec_chain", text: "child_process.exec(`" + "a".repeat(3850) + "x" },
    { name: "exec_concat_chain", text: "child_process.exec('" + "a".repeat(300) + "' + " + "x.".repeat(1500) + "y)" },
    { name: "tls_falsy_chain", text: "['rejectUnauthorized'] " + "=".repeat(50) + " Boolean( " + " ".repeat(3500) + "false)" },
    { name: "conn_str_chain", text: "Server=db.internal;" + "a=b;".repeat(900) + "Password=" + "x".repeat(200) },
    { name: "spawn_chain", text: "spawn('sh', [" + "'a', ".repeat(750) + "x" },
    { name: "spawn_brace_storm", text: "spawn(".repeat(300) + "{".repeat(2200) + "x" },
    { name: "iframe_unclosed_quote", text: 'sandbox="' + "allow-scripts ".repeat(280) + "x" },
    { name: "iframe_missing_second", text: 'sandbox="' + "allow-scripts ".repeat(280) + '"' },
    { name: "postmsg_no_close", text: "window.postMessage(" + "a, '*', ".repeat(480) + "x" },
    { name: "cors_repeat_origin", text: "origin: '*' ".repeat(320) + "x" },
    { name: "twig_raw_brace_storm", text: "{{".repeat(2000) },
    { name: "diag_error_storm", text: "Error()".repeat(580) },
    { name: "xml_unclosed_comment_storm", text: "<!--".repeat(950) + "x" },
    { name: "grant_all_repeat", text: "GRANT ALL ".repeat(380) + "x" },
    { name: "sql_grant_to_storm", text: "GRANT ALL ON ".repeat(80) + "a TO ".repeat(250) + "b, ".repeat(500) + "x" },
    { name: "xml_attr_storm", text: "<application " + 'android:foo="bar" '.repeat(210) + ">" },
    { name: "xml_provider_storm", text: "<provider " + 'android:name="x" '.repeat(220) },
    { name: "rkyv_module_chain", text: "rkyv::" + "a::".repeat(1200) + "access_unchecked::<" + "T".repeat(150) },
    { name: "dotnet_ns_chain", text: "new " + "A.".repeat(1900) + "Foo()" },
    { name: "tauri_csp_unclosed", text: '"csp": "' + "default-src 'self'; ".repeat(190) },
    { name: "gha_semver_dots", text: "uses: actions/" + "b".repeat(3700) + "@v1." + "1.".repeat(40) + "!" },
    { name: "yaml_colon_storm", text: "image: " + "a:b/".repeat(950) + "x" },
    { name: "tf_cidr_storm", text: "cidr_blocks = [" + '"10.0.0.1/32", '.repeat(260) + "]" },
    { name: "sql_grant_comma_storm", text: "GRANT ALL ON " + "a, ".repeat(1100) + "TO " + "b, ".repeat(200) + "x" },
    { name: "set_config_tenant_storm", text: "set_config('" + "tenant".repeat(600) + "', x" },
    { name: "redis_acl_nopass_storm", text: "user default on " + "nopass ".repeat(540) + "x" },
    { name: "mongo_bindip_storm", text: "bindIp: '" + "127.0.0.1, ".repeat(340) + "0.0.0.0, " + "!" },
    { name: "mongo_bindip_ipv6_storm", text: "bindIp: ::, " + "127.0.0.1, ".repeat(300) + "'x" },
    { name: "orm_engine_unclosed", text: "create_engine(" + "a".repeat(3850) + "x" },
    { name: "orm_log_arr_unclosed", text: "log: [" + "'query', ".repeat(400) + "x" },
    { name: "nested_parens", text: "f(" + "(".repeat(1800) + "x" + ")".repeat(1800) + ")" },
    { name: "ollama_origins_comma_space_storm", text: 'OLLAMA_ORIGINS = "' + ",   ".repeat(900) + 'x"' },
    { name: "ollama_host_url_storm", text: 'OLLAMA_HOST = "http://' + "0.".repeat(1800) + 'example.com"' },
    { name: "ollama_var_default_storm", text: "${A:-".repeat(650) + "11434:11434" },
    { name: "ollama_cmdsub_heredoc_storm", text: "$(".repeat(1200) + "<<".repeat(700) + "x" },
    { name: "qt_webengine_env_storm", text: 'qputenv("QTWEBENGINE_DISABLE_SANDBOX", ' + "QByteArray(".repeat(300) + '"0"' + ")".repeat(300) + ")" },
    { name: "android_nsc_attr_storm", text: "<certificateTransparency " + 'a="b" '.repeat(550) + 'enabled="true" />' },
    { name: "redis_tls_repl_storm", text: "tls-replication " + " ".repeat(3800) + "yes" },
    { name: "kafka_listeners_storm", text: '- "KAFKA_CFG_LISTENERS=' + "SASL_SSL://broker:9093,".repeat(160) + 'x"' },
  ];
}

function writeAdversarialWorkspace(tmpDir) {
  const dirs = {};

  // 1. Web adversarial workspace
  const webDir = path.join(tmpDir, "web");
  fs.mkdirSync(path.join(webDir, "a", "b", "c", "d", "e", "f", "g", "h"), { recursive: true });
  fs.writeFileSync(
    path.join(webDir, "evil.js"),
    Array(120).fill("spawn('sh', [" + "'a', ".repeat(400) + "]); // " + "/* ".repeat(200)).join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, "evil.tsx"),
    Array(120).fill('dangerouslySetInnerHTML={{ ' + 'a: "x", '.repeat(450) + "}}").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, "evil.html"),
    Array(120).fill('<iframe sandbox="' + "allow-scripts ".repeat(260) + '">').join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, "evil.py"),
    Array(120).fill("yaml.load(" + "a, ".repeat(1200) + "x").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, "evil.ts"),
    Array(120).fill('console.log("' + '\\"'.repeat(1800) + '")').join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, "diag-storm.js"),
    Array(60).fill("Error()".repeat(580)).join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, "diag-regex-storm.js"),
    [
      ...Array(30).fill("console.log(" + "/[".repeat(1800) + ");"),
      ...Array(30).fill("console.log(" + "/(".repeat(1800) + ");"),
      ...Array(30).fill("console.log(" + "/ ".repeat(1800) + ");"),
      ...Array(30).fill("console.log(" + "a / ".repeat(900) + "b);"),
    ].join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, "spawn-storm.js"),
    Array(60).fill("spawn(".repeat(300) + "{".repeat(2200) + "x").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, "template.twig"),
    Array(60).fill("{{".repeat(2000)).concat(Array(60).fill("<!--".repeat(950) + "x")).join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, ".env"),
    Array(120).fill("SECRET_KEY_" + "A".repeat(80) + "=" + "b".repeat(3600)).join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(webDir, "a", "b", "c", "d", "e", "f", "g", "h", "space #1;quote'.js"),
    "export const ok = 1;\n",
    "utf8"
  );
  dirs.web = webDir;

  // 2. Mobile adversarial workspace
  const mobDir = path.join(tmpDir, "mobile");
  fs.mkdirSync(mobDir, { recursive: true });
  fs.writeFileSync(
    path.join(mobDir, "AndroidManifest.xml"),
    "<manifest>\n" +
      '  <application android:allowBackup="true"\n' +
      "  " +
      "<!--".repeat(25000) +
      "\n  />\n" +
      Array(120).fill('  <service android:exported="true" ' + 'android:foo="bar" '.repeat(180) + "/>").join("\n") +
      "\n</manifest>\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(mobDir, "Info.plist"),
    "<plist><dict>\n  <key>NSAllowsArbitraryLoads</key>\n  " + "<!--".repeat(25000) + "\n  <false/>\n</dict></plist>\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(mobDir, "App.tsx"),
    Array(120).fill("<WebView originWhitelist={[" + "'https://a.com', ".repeat(200) + "]}").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(mobDir, "Ssl.kt"),
    Array(120).fill("override fun onReceivedSslError(v: WebView?, h: SslErrorHandler?, e: SslError?) { " + "{ } ".repeat(800) + "}").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(mobDir, "network_security_config.xml"),
    "<network-security-config>\n  <debug-overrides>\n" +
      Array(150).fill('    <!-- padding --><domain includeSubdomains="true">example.com</domain>').join("\n") +
      '\n    <trust-anchors><certificates src="user" /></trust-anchors>\n  </debug-overrides>\n</network-security-config>\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(mobDir, "RxDos.kt"),
    "fun f() {\n" +
      Array(2000).fill("  registerReceiver(rx, filter, Context.RECEIVER_NOT_EXPORTED)").join("\n") +
      "\n  val flag = Context.RECEIVER_EXPORTED\n}\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(mobDir, "SingleLineManifest.xml"),
    "<manifest><application>\n" +
      Array(1500).fill('<activity android:name=".A" android:exported="false" android:permission="com.example.P"/>').join("\n") +
      "\n</application></manifest>\n",
    "utf8"
  );
  dirs.mobile = mobDir;

  // 3. Desktop adversarial workspace
  const dskDir = path.join(tmpDir, "desktop");
  fs.mkdirSync(path.join(dskDir, "src-tauri", "capabilities"), { recursive: true });
  fs.writeFileSync(
    path.join(dskDir, "src-tauri", "tauri.conf.json"),
    '{"csp":"' + "default-src 'self'; ".repeat(190) + '"}\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(dskDir, "src-tauri", "capabilities", "cap.json"),
    Array(60).fill('{"identifier":"fs:allow-read","allow":[{"path":"' + "a/".repeat(1500) + '"}]}').join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(dskDir, "main.ts"),
    Array(120).fill('app.on("certificate-error", (e) => { ' + "{ } ".repeat(800) + "});").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(dskDir, "com.example.App.json"),
    "{\n" + '"id": 1,\n'.repeat(25000) + '"ok": true\n}\n',
    "utf8"
  );
  fs.writeFileSync(
    path.join(dskDir, "Info.plist"),
    "<plist><dict>\n  <key>NSAllowsArbitraryLoads</key>\n  " + "<!--".repeat(25000) + "\n  <false/>\n</dict></plist>\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(dskDir, ".env"),
    Array(60).fill('OLLAMA_ORIGINS="' + ",   ".repeat(800) + 'x"').join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(dskDir, "view.cc"),
    Array(60).fill('qputenv("QTWEBENGINE_DISABLE_SANDBOX", ' + "QByteArray(".repeat(250) + '"0"' + ")".repeat(250) + ");").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(dskDir, "docker-compose.yml"),
    "services:\n  ollama:\n    image: ollama/ollama:${" +
      "A".repeat(80) +
      ":-latest}\n    ports: [" +
      Array(200).fill('"${BIND:-127.0.0.1}:11434:11434"').join(", ") +
      "]\n" +
      Array(1000).fill("  svc_pad:\n    image: nginx:latest\n    ports:\n      - \"8080:80\"").join("\n") +
      "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(dskDir, "run.sh"),
    "#!/bin/sh\ndocker run \\\n" +
      Array(200).fill("  -e FOO=bar \\").join("\n") +
      "\n  -p ${BIND:-127.0.0.1}:11434:11434 \\\n  ollama/ollama:${TAG:-latest}\n" +
      Array(40).fill("docker run " + "-e A=1 ".repeat(300) + "nginx:latest").join("\n") +
      "\n" +
      Array(25).fill("ID=" + "$(".repeat(60) + "echo ok" + ")".repeat(60)).join("\n") +
      "\n" +
      Array(40).fill("cat <<'EOF'\n  docker run -p 11434:11434 ollama/ollama\nEOF").join("\n") +
      "\n" +
      "cat " +
      "<<FAKE ".repeat(200) +
      "\n",
    "utf8"
  );
  dirs.desktop = dskDir;

  // 4. Cloud adversarial workspace
  const cldDir = path.join(tmpDir, "cloud");
  fs.mkdirSync(path.join(cldDir, ".github", "workflows"), { recursive: true });
  fs.writeFileSync(
    path.join(cldDir, "main.tf"),
    Array(120).fill('resource "aws_s3_bucket" "b" { ' + 'tag = "x" '.repeat(360) + "}").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(cldDir, "sg_dos.tf"),
    Array(60).fill('resource "azurerm_network_security_rule" "r" { ' + 'destination_port_ranges=['.repeat(140) + ' "::/0" }').join("\n") +
      "\n" +
      Array(20).fill('resource "google_compute_firewall" "f" { ' + 'ports=['.repeat(400) + ' "::/0" }').join("\n") +
      "\n" +
      'resource "aws_security_group" "eg" {\n  egress {\n' +
      Array(3000).fill('    cidr_blocks = ["0.0.0.0/0"]').join("\n") +
      "\n  }\n}\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(cldDir, "Dockerfile"),
    "FROM node:22-alpine AS b\n" + Array(12000).fill("USER root").join("\n") + "\nFROM gcr.io/distroless/static-debian12@sha256:0000000000000000000000000000000000000000000000000000000000000000\nUSER 65532\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(cldDir, "pod.yaml"),
    "apiVersion: v1\nkind: Pod\nspec:\n" + Array(120).fill("  hostPath: " + "a: ".repeat(1200) + "x").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(cldDir, ".github", "workflows", "ci.yml"),
    Array(120).fill("      - uses: actions/" + "a".repeat(3600) + "@v1.2.3").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(cldDir, "iam_deny_dos.json"),
    '{"Version":"2012-10-17","Statement":[' +
      Array(2000).fill('{"Effect":"Deny","Action":"*","Resource":"*"}').join(",\n") +
      ']}\n',
    "utf8"
  );
  dirs.cloud = cldDir;

  // 5. Data adversarial workspace
  const datDir = path.join(tmpDir, "data");
  fs.mkdirSync(datDir, { recursive: true });
  fs.writeFileSync(
    path.join(datDir, "mig.sql"),
    Array(60)
      .fill("GRANT ALL ON " + "t, ".repeat(1000) + "TO " + "r, ".repeat(200) + "x;")
      .concat(Array(60).fill("GRANT ALL ON ".repeat(80) + "a TO ".repeat(250) + "b, ".repeat(500) + "x"))
      .join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(datDir, "mongod.conf"),
    Array(60)
      .fill("  bindIp: '" + "127.0.0.1, ".repeat(320) + "10.0.0.1'")
      .concat(Array(60).fill("  bindIp: ::, " + "127.0.0.1, ".repeat(300) + "'x"))
      .join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(datDir, "pg_hba.conf"),
    Array(120).fill("host all all " + "10.0.0.1/32 ".repeat(300) + "scram-sha-256").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(datDir, "orm.ts"),
    Array(120).fill("const p = new PrismaClient({ log: [" + "'query', ".repeat(380) + "] });").join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(datDir, "docker-compose.yml"),
    "services:\n  kafka:\n    environment:\n" +
      Array(60).fill('      - "KAFKA_CFG_LISTENERS=' + "SASL_SSL://broker:9093,".repeat(140) + 'x"').join("\n") +
      "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(datDir, "console_log_dos.ts"),
    Array(60)
      .fill("console.log(".repeat(100) + "u.password.length,".repeat(140))
      .concat(Array(60).fill("console.log(".repeat(250) + "a".repeat(250)))
      .join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(datDir, "orm_logging_dos.ts"),
    Array(60)
      .fill("logging: true, ".repeat(240))
      .concat(Array(60).fill('log: ["query"], '.repeat(220)))
      .join("\n") + "\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(datDir, "sql_dos.sql"),
    Array(60)
      .fill("x " + "SECURITY DEFINER ".repeat(200))
      .concat(["SET search_path = '';"])
      .concat(Array(60).fill("x " + "CREATE POLICY ".repeat(240)))
      .concat(Array(60).fill("GRANT ALL ON t ".repeat(180) + "TO " + "r,".repeat(380) + "app"))
      .join("\n") + "\n",
    "utf8"
  );
  dirs.data = datDir;

  // 6. Overlong-line (> MAX_LINE_LENGTH) boundary directory
  const overlongDir = path.join(tmpDir, "overlong");
  fs.mkdirSync(overlongDir, { recursive: true });
  const bigLine = "const x = " + '"a" + '.repeat(12000) + '"z";';
  fs.writeFileSync(path.join(overlongDir, "bundle.js"), `${bigLine}\nconst ok = 1;\n`, "utf8");
  fs.writeFileSync(path.join(overlongDir, "bundle.yaml"), `data: "${"a".repeat(65536)}"\n`, "utf8");
  fs.writeFileSync(path.join(overlongDir, "bundle.sql"), `SELECT '${"a".repeat(65536)}';\n`, "utf8");
  dirs.overlong = overlongDir;

  return dirs;
}

function main() {
  const probes = buildRegexProbes();
  const failures = [];
  let totalRegexes = 0;
  let maxSingleRegexMs = 0;
  let slowestRegexInfo = null;
  const inventoryMs = {};
  const overlongMs = {};

  const loadedGuards = GUARDS.map((g) => ({ ...g, mod: require(g.path) }));

  // 1. Per-regex backtracking fuzz across all 5 guards (primary + secondary lookahead/multiline regexes)
  const SECONDARY_REGEX_FIELDS = ["multilineRegex", "multilineTrigger", "nextCodeRegex", "nextLineRegex", "lookaheadStopRegex"];
  for (const g of loadedGuards) {
    const items = [];
    for (const r of g.mod.RED_FLAG_RULES || []) {
      if (r.regex instanceof RegExp) items.push({ kind: "red_flag", id: r.id, regex: r.regex });
      for (const field of SECONDARY_REGEX_FIELDS) {
        if (r[field] instanceof RegExp) {
          items.push({ kind: `red_flag.${field}`, id: r.id, regex: r[field] });
        }
      }
    }
    for (const e of g.mod.ENTRY_POINT_PATTERNS || []) {
      if (e.regex instanceof RegExp) items.push({ kind: "entry_point", id: e.type, regex: e.regex });
    }
    totalRegexes += items.length;
    for (const item of items) {
      if (!(item.regex instanceof RegExp)) continue;
      for (const probe of probes) {
        item.regex.lastIndex = 0;
        const t0 = performance.now();
        item.regex.test(probe.text);
        const dt = performance.now() - t0;
        if (dt > maxSingleRegexMs) {
          maxSingleRegexMs = dt;
          slowestRegexInfo = `${g.name}:${item.kind}:${item.id} on ${probe.name}`;
        }
        if (dt > SINGLE_REGEX_BUDGET_MS) {
          failures.push(
            `Regex budget exceeded (${dt.toFixed(1)}ms > ${SINGLE_REGEX_BUDGET_MS}ms): ${g.name}:${item.kind}:${item.id} on probe "${probe.name}"`
          );
        }
      }
    }
  }

  // 1b. Linear-time diagnostic & comment parser fuzz across all 5 guards (JS regex/slash/bracket storms)
  const diagProbes = [
    { name: "diag_regex_unclosed_class", lines: Array(25).fill("console.log(" + "/[".repeat(1800) + ");") },
    { name: "diag_regex_paren_storm", lines: Array(25).fill("console.log(" + "/(".repeat(1800) + ");") },
    { name: "diag_slash_space_storm", lines: Array(25).fill("console.log(" + "/ ".repeat(1800) + ");") },
    { name: "diag_division_chain", lines: Array(25).fill("console.log(" + "a / ".repeat(900) + "b);") },
  ];
  const commentRegexStormLine = "/[".repeat(1800) + " // /*";
  for (const g of loadedGuards) {
    for (const dp of diagProbes) {
      const t0 = performance.now();
      g.mod.maskDiagnosticLines(dp.lines, ".js");
      const dt = performance.now() - t0;
      if (dt > PARSER_BATCH_BUDGET_MS) {
        failures.push(
          `Diagnostic parser budget exceeded (${dt.toFixed(1)}ms > ${PARSER_BATCH_BUDGET_MS}ms): ${g.name} on ${dp.name}`
        );
      }
    }
    const tStrip0 = performance.now();
    for (let i = 0; i < 10; i++) g.mod.stripInlineComment(commentRegexStormLine, ".js");
    const dtStrip = performance.now() - tStrip0;
    if (dtStrip > PARSER_BATCH_BUDGET_MS) {
      failures.push(
        `stripInlineComment regex budget exceeded (${dtStrip.toFixed(1)}ms > ${PARSER_BATCH_BUDGET_MS}ms): ${g.name}`
      );
    }
    const tMask0 = performance.now();
    g.mod.maskMultilineBlockComments(Array(10).fill(commentRegexStormLine), ".js");
    const dtMask = performance.now() - tMask0;
    if (dtMask > PARSER_BATCH_BUDGET_MS) {
      failures.push(
        `maskMultilineBlockComments regex budget exceeded (${dtMask.toFixed(1)}ms > ${PARSER_BATCH_BUDGET_MS}ms): ${g.name}`
      );
    }
  }

  // 2. Full buildInventory() exhaustion and overlong-line boundary fuzz across all 5 guards
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sevia-fuzz-"));
  try {
    const dirs = writeAdversarialWorkspace(tmpDir);
    for (const g of loadedGuards) {
      const t0 = performance.now();
      const inv = g.mod.buildInventory(dirs[g.name], { maxEntries: 0, maxRedFlags: 0 });
      const dt = performance.now() - t0;
      inventoryMs[g.name] = Number(dt.toFixed(1));
      if (!inv || typeof inv !== "object" || typeof inv.total_files_walked !== "number") {
        failures.push(`${g.name}: buildInventory returned invalid object on adversarial workspace`);
      }
      if (dt > INVENTORY_BUDGET_MS) {
        failures.push(`${g.name}: adversarial buildInventory exceeded budget (${dt.toFixed(1)}ms > ${INVENTORY_BUDGET_MS}ms)`);
      }

      const tOver0 = performance.now();
      const overInv = g.mod.buildInventory(dirs.overlong, { maxEntries: 0, maxRedFlags: 0 });
      const dtOver = performance.now() - tOver0;
      overlongMs[g.name] = Number(dtOver.toFixed(1));
      if (dtOver > OVERLONG_LINE_BUDGET_MS) {
        failures.push(`${g.name}: overlong-line buildInventory exceeded budget (${dtOver.toFixed(1)}ms > ${OVERLONG_LINE_BUDGET_MS}ms)`);
      }
      if (overInv.skipped_overlong_lines < 1 || overInv.coverage?.complete !== false) {
        failures.push(
          `${g.name}: overlong-line boundary must increment skipped_overlong_lines (>=1) and set coverage.complete=false (got skipped=${overInv.skipped_overlong_lines}, complete=${overInv.coverage?.complete})`
        );
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const report = {
    status: failures.length === 0 ? "ok" : "failed",
    guards_tested: loadedGuards.length,
    regexes_tested: totalRegexes,
    probes_per_regex: probes.length,
    total_regex_evaluations: totalRegexes * probes.length,
    max_single_regex_ms: Number(maxSingleRegexMs.toFixed(2)),
    slowest_regex: slowestRegexInfo,
    single_regex_budget_ms: SINGLE_REGEX_BUDGET_MS,
    inventory_budget_ms: INVENTORY_BUDGET_MS,
    inventory_ms: inventoryMs,
    overlong_ms: overlongMs,
  };

  if (failures.length > 0) {
    console.error(JSON.stringify({ ...report, failures }, null, 2));
    process.exit(1);
  }

  console.log(JSON.stringify(report, null, 2));
}

main();
