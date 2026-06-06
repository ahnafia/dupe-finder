CXX      = clang++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra
TARGET   = dupefinder

$(TARGET): dupefinder.cpp
	$(CXX) $(CXXFLAGS) -o $(TARGET) dupefinder.cpp

clean:
	rm -f $(TARGET)

.PHONY: clean
