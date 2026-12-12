// A helper that RECEIVES attacker data from another file.
//
// The value `req.query` is an attacker's, and it arrives here as `user`.
// This file shows no attacker input of its own -- it never reads a request.
//
// Under the trust anchor, a file with no untrusted source of its own has no
// way for an attacker's value to arrive, so what enters its functions is
// the operator's. The path sink then refuses the operator's value.
//
// This is the RECALL the anchor costs, measured rather than asserted: the
// published 0.4.10 artifact reports this finding and the current build does
// not.
function handle(user) {
  fs.readFile(user, function (err, data) {});
}
