# Experimental ZAP fuzzer signing template

**Status:** The Go signer has offline fixture tests. The JavaScript processor is
an unverified template: it has not been tested with a live ZAP installation or
OnlyFans. Do not assume ZAP will stop before sending a request on a script
error: verify against a fake local test target first, then manually inspect
ZAP's output. The exact-URL allowlist protects the signer, not ZAP itself; a
misconfigured or missing processor, another ZAP feature, or a script failure
could still send an out-of-scope or stale-signed request. Use only with explicit
authorization and scope, one thread, and a rate/delay agreed with the operator.

The signer only generates `time`, `sign`, and `user-id` for a GET. It reads the
existing unpaid test account's auth file locally and **never contacts the
service**. Your captured ZAP request must already contain the same unpaid
account's other required authentication headers and cookies. Signatures are
short-lived and the bundled signing rules may be stale. No bypass is implied.

## Configure

1. Build `gofscraper` from this branch. Copy `authorized-targets.example.json`
   outside the repository, and replace the placeholders with the **exact URLs**
   for your own authorized test conversations, including the actual query
   string and its order as ZAP sends it. Supported paths are only
   `https://onlyfans.com/api2/v2/chats/NUMERIC_ID/messages` and optional query.
   The helper will refuse any URL not exactly in that file. The allowlist cannot
   establish ownership; you must choose only in-scope IDs. The query can include
   pagination parameters; only list ones you are authorized to test.
2. Copy `payloads.example.txt` outside the repository and replace each line
   with the corresponding numeric conversation ID. These are **conversation**
   IDs, not photo/video IDs. No built-in enumeration or numeric ranges are
   included. With only one conversation, use its ID alone; this does not test
   item-ID authorization bypasses.
3. Copy `fuzz-processor.js` locally. Edit its three absolute paths to the
   executable, the exact-URL allowlist, and your unpaid auth file. Optionally
   configure a local rules file. Do not put passwords, cookies, or signed URLs
   in the script. Protect local files and never commit or share your auth file,
   ZAP session, signed requests or report without sanitizing it.
4. Import the script as an **HTTP Fuzzer Processor** in ZAP using a JavaScript
   engine with `Java.type`/Java interop (availability depends on ZAP's installed
   add-ons). In a captured GET to your own chat messages, select only the
   numeric conversation ID as the fuzz location. Add your local payload file.
   Under Message Processors, add this script so it runs *after payload injection*
   and no later processor modifies the URL or signing headers. Configure one
   thread, rate/delay inside your permission, and disable redirects and active
   scanning. Check ZAP's installed version and its documentation for UI details.
5. First validate script execution and failure handling using a fake local
   target and a fake signer executable (do not submit real credentials). Make
   the fake signer reject and confirm **no request is sent** and the fuzzer
   stops. If it doesn't, do not run the template. Then confirm exactly one
   allowlisted test request is signed immediately before sending and inspect
   the result in ZAP. Do not continue on signing or script errors. The Go
   signer's allowlist intentionally rejects local fake URLs, so substitute a
   fake signer for this safety check rather than changing production scope.

Use an unchanged successful unpaid-account request as a control; compare each
response's access state and whether full media is actually accessible. HTTP
200 alone does not prove a leak; signature/session errors are inconclusive.
If the service rejects otherwise valid requests, stop and refresh the rules or
session locally rather than broadening the scope. Only test items/accounts
within your written authorization. The processor does not limit request rate,
prevent redirects itself, or parse results for leaks; configure and review
those in ZAP. An error message intentionally excludes sensitive details.
