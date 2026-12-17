CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Iinclude

SRCS = src/crc32.c src/header.c src/decoder.c src/dispatch.c
OBJS = $(SRCS:.c=.o)

all: libframecodec.a

libframecodec.a: $(OBJS)
	ar rcs $@ $(OBJS)

%.o: %.c include/framecodec.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) libframecodec.a
