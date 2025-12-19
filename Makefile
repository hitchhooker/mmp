PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
CARGO ?= cargo
INSTALL ?= install

FEATURES ?= tpm

.PHONY: all build release install uninstall clean test help

all: release

build:
	$(CARGO) build --features $(FEATURES)

release:
	$(CARGO) build --features $(FEATURES) --release

install:
	@test -f target/release/mmp || { echo "error: run 'make release' first"; exit 1; }
	$(INSTALL) -d $(DESTDIR)$(BINDIR)
	$(INSTALL) -m 755 target/release/mmp $(DESTDIR)$(BINDIR)/mmp
	$(INSTALL) -m 755 scripts/mmp-rofi $(DESTDIR)$(BINDIR)/mmp-rofi

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/mmp $(DESTDIR)$(BINDIR)/mmp-rofi

clean:
	$(CARGO) clean

test:
	$(CARGO) test --features $(FEATURES)

build-no-tpm:
	$(CARGO) build

release-no-tpm:
	$(CARGO) build --release

install-no-tpm:
	@test -f target/release/mmp || { echo "error: run 'make release-no-tpm' first"; exit 1; }
	$(INSTALL) -d $(DESTDIR)$(BINDIR)
	$(INSTALL) -m 755 target/release/mmp $(DESTDIR)$(BINDIR)/mmp

help:
	@echo "mmp - secure password manager"
	@echo ""
	@echo "targets:"
	@echo "  release        build release binary (default)"
	@echo "  install        install to $(BINDIR)"
	@echo "  uninstall      remove from $(BINDIR)"
	@echo "  clean          remove build artifacts"
	@echo "  test           run tests"
	@echo ""
	@echo "examples:"
	@echo "  make && sudo make install"
	@echo "  make && make PREFIX=~/.local install"
