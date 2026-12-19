CC      = x86_64-w64-mingw32-gcc
CFLAGS  = -std=c11 -Wall -Wextra -O2
LDFLAGS = -lshlwapi -ladvapi32
TARGET  = AntiForensicDetector.exe

SRCS = main.c \
       timestamps/timestamps.c \
       logs/logs.c \
       artifacts/artifacts.c \
       hiding/hiding.c \
       wiping/wiping.c \
       report/report.c

OBJS = $(SRCS:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean
