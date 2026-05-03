#Makefile

all: 1m-block

1m-block: main.o 
	g++ -o 1m-block main.o -lnetfilter_queue

main.o: main.c++ nethdrs.h
	g++ -c -o main.o main.c++

clean:
	rm -f 1m-block
	rm -f *.o
