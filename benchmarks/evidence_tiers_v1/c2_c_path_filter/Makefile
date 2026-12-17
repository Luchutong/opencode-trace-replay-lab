CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Iinclude

SRCS = src/extcheck.c src/pathfilter.c src/loader.c
OBJS = $(SRCS:.c=.o)

all: libpathfilter.a

libpathfilter.a: $(OBJS)
	ar rcs $@ $(OBJS)

%.o: %.c include/pathfilter.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) libpathfilter.a
