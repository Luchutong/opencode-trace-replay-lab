CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Iinclude

SRCS = src/cidr.c src/ratelimit.c src/policy.c
OBJS = $(SRCS:.c=.o)

all: libingresspolicy.a

libingresspolicy.a: $(OBJS)
	ar rcs $@ $(OBJS)

%.o: %.c include/ingresspolicy.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) libingresspolicy.a
