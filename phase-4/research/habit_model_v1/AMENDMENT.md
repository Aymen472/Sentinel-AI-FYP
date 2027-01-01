# Amendment, 2027-01-01, written before the second scoring

Attempt 1 was frozen, scored once on the seven releases and passed (20/22 insiders with rules 2.5 and 2.8, 0.40% of normal user-days;
`check_attempt_1.json`, `protocol_attempt_1.sha256`, `model_attempt_1.json`). Afterwards a test fed CERT events through the live
input code and found different alerts for 10 of 37 accounts. Cause: CERT also has "unplug" and "file copy" rows, and the
study used their hours in the "how unusual is this hour" numbers. The live job only reads sign-ins, sign-outs and plug-ins.
So attempt 1 did not measure what would run live, and it must not be quoted as the live result.

Change: the study reads only these three kinds of events; the trees and the limit are learnt again by the same script
on r4.2 and r5.2. Nothing else changes: same numbers, tree size, gate, budget and conditions.
The seven releases are then scored a SECOND time. The reason for the change is the input mismatch, not the result, but it is a second
look and is reported as such.
