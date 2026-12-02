// ZAP HTTP Fuzzer Processor template (JavaScript engine with Java interop).
// Set absolute paths locally. These files must be trusted and private.
var gofscraper = "/absolute/path/to/bin/gofscraper";
var allowlist = "/absolute/path/to/authorized-targets.json";
var authFile = "/absolute/path/to/unpaid-auth.json";
// Set to "" for the built-in rules. Do not put credentials in this script.
var rulesFile = "";

function processMessage(utils, message) {
  var header = message.getRequestHeader();
  // Remove stale signatures even when the helper fails.
  header.setHeader("sign", null);
  header.setHeader("time", null);
  try {
    var ArrayList = Java.type("java.util.ArrayList");
    var ProcessBuilder = Java.type("java.lang.ProcessBuilder");
    var OutputStreamWriter = Java.type("java.io.OutputStreamWriter");
    var BufferedReader = Java.type("java.io.BufferedReader");
    var InputStreamReader = Java.type("java.io.InputStreamReader");
    var TimeUnit = Java.type("java.util.concurrent.TimeUnit");
    var args = new ArrayList();
    args.add(gofscraper); args.add("zap-sign"); args.add("--allowlist"); args.add(allowlist);
    args.add("--auth-file"); args.add(authFile);
    if (rulesFile !== "") { args.add("--rules-file"); args.add(rulesFile); }
    var builder = new ProcessBuilder(); builder.command(args); builder.redirectErrorStream(true);
    var process = builder.start();
    var writer = new OutputStreamWriter(process.getOutputStream(), "UTF-8");
    writer.write(JSON.stringify({method: String(header.getMethod()), url: String(header.getURI().toString())}));
    writer.close();
    if (!process.waitFor(5, TimeUnit.SECONDS)) { process.destroyForcibly(); throw new Error("signer timeout"); }
    if (process.exitValue() !== 0) { throw new Error("signer rejected request"); }
    var reader = new BufferedReader(new InputStreamReader(process.getInputStream(), "UTF-8"));
    var line = reader.readLine(); reader.close();
    var result = JSON.parse(String(line));
    if (!result.sign || !result.time || !result["user-id"]) { throw new Error("invalid signer result"); }
    header.setHeader("user-id", result["user-id"]);
    header.setHeader("time", result.time);
    header.setHeader("sign", result.sign);
  } catch (e) {
    utils.stopFuzzer();
    throw new Error("Signing failed; stopped fuzzer. Check configuration locally.");
  }
}
function processResult(utils, fuzzResult) { return true; }
function getRequiredParamsNames() { return []; }
function getOptionalParamsNames() { return []; }
