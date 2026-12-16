# Stage 3 repair light recheck

Reviewed 61e8d6d27a0d4b7938aa7a19117789856ad94925 in an offline container.
The small job example again produced no upgrades at two slots and a valid
three-upgrade bundle at three slots. The prior 71-release case passed.
Variants with 8, 10 and 12 clients (103, 135 and 167 releases) all filled
the available 9, 11 and 13 slots and closed the library exposure.

The exact day 10^31, 10^40 and 10^400 was accepted by as_of on /summary,
/exposures and /deployments/d1. The following day was refused in each case.
The chain/cycle and risk checkpoint matched the previous revision.

Run stage3_recheck.py light from an isolated client that can reach the
service on loopback port 8080. The timed worst-case probe is the same script
with the worst argument.
