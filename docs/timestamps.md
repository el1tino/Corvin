# Independent timestamps

Each audit checkpoint is signed with Corvin's key and carries the time on
Corvin's clock. Whoever runs the server controls both. They could make up a
history later, date it back and sign it, and every hash and signature would be
right.

A timestamp authority closes that gap. It signs the hash of each checkpoint
together with the time on its own clock (RFC 3161). Every event a stamped
checkpoint covers existed by that time, whatever Corvin's own clock said. The
stamp can be checked without Corvin's key and without the authority.

It is off until you set an authority. Any service that speaks RFC 3161 works.
This guide uses Sectigo's qualified service, the one Corvin was tested with.

**What leaves Corvin:** a SHA-256 hash, a random number and the usual details
of a web request. No incident data and no names.

## Set it up

You need signed checkpoints first: `AUDIT_SIGNING_KEY`, or better a
[separate signer](audit-signer.md).

1. **Read the authority's terms.** Sectigo's disclosure statement says that it
   may charge fees, and it asks scripts to wait 15 seconds or more between
   stamps. Corvin's schedule keeps that distance. There is one stamp per
   checkpoint: every `AUDIT_CHECKPOINT_INTERVAL_SECONDS` while something
   happens, right after a confirmed decision, a recorded submission or a closed
   incident, and when someone signs one by hand.
2. **Get the authority's certificate** from a sample stamp:

   ```bash
   echo test > sample.txt
   openssl ts -query -data sample.txt -sha256 -cert -out sample.tsq
   curl -H "Content-Type: application/timestamp-query" --data-binary @sample.tsq \
     https://timestamp.sectigo.com/qualified -o sample.tsr
   openssl ts -reply -in sample.tsr -token_out -out sample.p7b
   openssl pkcs7 -inform DER -in sample.p7b -print_certs \
     | awk '/^subject=/ {keep = /CA R35/} keep && /BEGIN/,/END/' > timestamp-ca.pem
   openssl x509 -in timestamp-ca.pem -noout -subject -enddate -fingerprint -sha256
   ```

   In December 2026 this gave "Sectigo Qualified Time Stamping CA R35", valid
   until October 2035, with the SHA-256 fingerprint
   `CD:0A:3E:00:A1:BD:AE:3A:15:9F:A9:E3:D7:0F:8E:66:4F:56:0F:DC:E1:63:57:CB:E4:40:ED:0B:0D:88:24:4F`.
3. **Compare the fingerprint** with a source other than that download: the
   authority's own documents, and for a qualified service the EU trusted list.
   Everything that follows rests on this certificate. We did not check
   Sectigo's entry on the trusted list for you.
4. **Set both settings** and restart Corvin:

   ```bash
   AUDIT_TIMESTAMP_URL=https://timestamp.sectigo.com/qualified
   AUDIT_TIMESTAMP_CA_FILE=/etc/corvin/timestamp-ca.pem
   ```

   Corvin does not start with only one of them, without signed checkpoints, or
   with a file that holds no certificate.
   With Docker Compose, mount the file into the `web` service first.
5. **Sign a checkpoint**: open *Signed checkpoints* on the Audit page.
   "Independent time" there names the authority and the time of the last stamp.

## Check the stamps

Give the verifier the same certificate:

```bash
pip install cryptography tsp-client
python scripts/verify_audit_export.py export.json --timestamp-ca timestamp-ca.pem
```

It checks each stamp in the export and in the `--checkpoints` file: that it is
for that checkpoint, that it leads to your certificate, that the chain still
has the checkpoint's hash there, and that the time on the stamp is within 5
minutes of the time the checkpoint says it was signed. Then it says up to which
event the history is covered, and by when it existed. It also names:

- events first stamped more than a day after the time they carry. They are from
  before timestamps were turned on or while there were none, or someone added
  them later with an older date. The file cannot tell which;
- events that carry a time after their own stamp: Corvin's clock was wrong;
- events no stamp covers yet.

These three are notes, not failures. If the first one comes as a surprise, find
out why.

The [daily check](routine-verification.md) does the same with
`VERIFIER_TIMESTAMP_CA`, and says it in its report.

An export of one incident holds the first stamped checkpoint for each of its
events, so it shows since when they exist without the rest of the trail.

You do not have to take Corvin's word for any of this. OpenSSL can check one
line of the checkpoint file, saved as `checkpoint.json`:

```bash
python3 - checkpoint.json <<'EOF'
import base64, json, sys
checkpoint = json.load(open(sys.argv[1]))
token = checkpoint.pop("timestamp")["token"]
open("token.der", "wb").write(base64.b64decode(token))
open("signed.json", "w").write(json.dumps(checkpoint, sort_keys=True, separators=(",", ":")))
EOF
openssl ts -verify -data signed.json -in token.der -token_in -CAfile timestamp-ca.pem -partial_chain
openssl ts -reply -in token.der -token_in -text
```

## When there is no stamp

If the authority does not answer, or its answer does not check out, the
checkpoint is signed and stored without a stamp. The log and the checkpoint's
event in the trail say why, the Audit page shows it, and the next scheduled
checkpoint tries again. A stamp made then covers the events in between too,
only later than usual.

If the message is that the two clocks disagree, check the clock on the signer's
host first (or on Corvin's, without a separate signer).

## When the authority changes its certificate

A new signing certificate under the same CA needs nothing. For a new CA, add
its certificate to the same PEM file and keep the old one: the older stamps
need it. Do the same in the copies used for checking. A stamp is checked as of
its own time, so it stays good after the certificates expire.

## What this does not show

- **That what people entered was true**, or that nothing was left out.
- **An exact time for each event.** A stamp says "no later than". The gap is
  the time to the next checkpoint, 15 minutes by default.
- **Anything for the time before the first stamp**, except that it all existed
  by then.
- **Whether the authority's certificate was revoked.** Neither Corvin nor its
  verifier asks. If you hear of a problem with the authority, check its
  certificates by hand.
- **What a stamp is worth in court.** Ask your legal team, and whether they need
  a qualified service.
