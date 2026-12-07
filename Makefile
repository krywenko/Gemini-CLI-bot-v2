
CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra
LDFLAGS  ?= -lcurl -pthread

TARGET   := gemibot
SRC      := gemibot.cpp
PREFIX   ?= /usr/local
CONFDIR  := /etc/genibot

.PHONY: all clean install uninstall

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -I. $(SRC) -o $(TARGET) $(LDFLAGS)

install: $(TARGET)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(TARGET) $(DESTDIR)$(PREFIX)/bin/$(TARGET)
	install -d $(DESTDIR)$(CONFDIR)
	@if [ ! -f $(DESTDIR)$(CONFDIR)/config.ini ]; then \
		install -m 0600 config.ini $(DESTDIR)$(CONFDIR)/config.ini; \
		echo "Installed default config to $(DESTDIR)$(CONFDIR)/config.ini"; \
	else \
		echo "Preserved existing $(DESTDIR)$(CONFDIR)/config.ini"; \
	fi

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(TARGET)

clean:
	rm -f $(TARGET)

