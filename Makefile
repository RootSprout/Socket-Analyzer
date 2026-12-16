CC := gcc
CFLAGS := -Wall -Wextra -O2
TARGET := packet_analyzer

.PHONY: all run clean

all: $(TARGET)

$(TARGET): packet_analyzer.c
	$(CC) $(CFLAGS) $< -o $@

run: $(TARGET)
	sudo ./$(TARGET)

clean:
	rm -f $(TARGET)
