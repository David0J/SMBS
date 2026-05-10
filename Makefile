CXX      = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -pthread
LIBS     = -lssl -lcrypto

all: bank_server bank_client stress_test

bank_server: bank_server.cpp smbs.hpp
	$(CXX) $(CXXFLAGS) -o bank_server bank_server.cpp $(LIBS)

bank_client: bank_client.cpp smbs.hpp
	$(CXX) $(CXXFLAGS) -o bank_client bank_client.cpp

stress_test: stress_test.cpp smbs.hpp
	$(CXX) $(CXXFLAGS) -o stress_test stress_test.cpp

clean:
	rm -f bank_server bank_client stress_test
	rm -rf accounts users.auth
