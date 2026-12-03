# `make` builds the daemon. `make insomnia` builds it and runs it in the
# foreground against the zebra-rs of this host. The target has the name
# of its counterpart in the zebra-rs tree, which runs zebra-rs with
# `--feature insomnia`:
#
#   zebra-rs$ make insomnia
#   insomnia$ make insomnia
#
# Tests and packages have their own Makefiles: `make -C bdd dhcp`,
# `make -C packaging amd64`.

.PHONY: build insomnia

build:
	cargo build --release

# insomnia runs as root here, as it does in its unit. zebra-rs's
# `make insomnia` gets by with file capabilities on the binary, but those do
# not reach the `nft`, `swanctl` and `systemctl` insomnia runs, and it
# writes under /etc/swanctl and /run/insomnia.
#
# The packaged daemon is stopped first: two insomnias would both
# enforce the configuration and both claim the show commands. It is
# not started again when this one exits.
#
# Only the daemon is this tree's. The units it starts
# (insomnia-keepalived@, insomnia-kea-dhcp{4,6}@, insomnia-dhcp-relay)
# and their programs are the installed package's.
#
# RUST_LOG passes through sudo: `RUST_LOG=debug make insomnia`.
insomnia: build
	@if systemctl is-active --quiet insomnia.service 2>/dev/null; then \
		echo "make insomnia: stopping insomnia.service; 'sudo systemctl start insomnia' starts it again"; \
		sudo systemctl stop insomnia.service; \
	fi
	@sudo --preserve-env=RUST_LOG target/release/insomnia
