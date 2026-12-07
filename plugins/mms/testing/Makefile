.PHONY: test test-replay

test:
	@btest -c btest.cfg

test-replay: export MMS_READ_REPLAY_SURICATA ?= $(abspath ../../../../suricata-8.0.4-study)
test-replay:
	@mkdir -p .tmp-replay
	@out=$$(mktemp -d "$(CURDIR)/.tmp-replay/run.XXXXXXXX") && \
		printf 'Replay evidence: %s\n' "$$out" && \
		btest -c btest.cfg -d -t -s "workdir=$$out" \
			-s "StateFile=$$out/.btest.failed.dat" replay-tests/read-two-floats.btest
