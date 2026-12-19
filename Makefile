# AegisGate Lens — build targets
# The store zip is built by scripts/build-store-zip.sh (the mechanical,
# manifest-verifying builder; replaces the hand-rolled ritual and the
# deprecated platform build-lens-extension tool, which expects the
# pre-v0.2.0 layout and cannot build this tree).

.PHONY: store-zip help

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "};{printf "  %-14s %s\n",$$1,$$2}'

store-zip: ## Build the AMO store zip (verifies every manifest ref; fails loudly)
	@bash scripts/build-store-zip.sh
