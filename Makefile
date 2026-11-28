CXX      ?= g++
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -Wpedantic
CPPFLAGS ?= -Iinclude

BUILD := build
SRC   := $(wildcard src/*.cpp)
OBJ   := $(patsubst src/%.cpp,$(BUILD)/%.o,$(SRC))

.PHONY: all clean test benchmark benchmark-quick sanitize sanitize-test

all: $(BUILD)/log_analyzer $(BUILD)/gen_dataset

$(BUILD)/log_analyzer: $(OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/gen_dataset: $(BUILD)/util.o $(BUILD)/gen_dataset.o
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/%.o: src/%.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/gen_dataset.o: tools/gen_dataset.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD):
	mkdir -p $@

test: all
	python3 tests/run_tests.py

benchmark: all
	python3 scripts/benchmark.py

benchmark-quick: all
	python3 scripts/benchmark.py --records 100000,1000000 --runs 3 --warmups 1

sanitize: | $(BUILD)
	$(CXX) $(CPPFLAGS) -O1 -g -std=c++17 -Wall -Wextra -fsanitize=address,undefined \
		src/*.cpp -o $(BUILD)/log_analyzer_asan

sanitize-test: sanitize $(BUILD)/gen_dataset
	LOG_ANALYZER_BIN=$(BUILD)/log_analyzer_asan python3 tests/run_tests.py

clean:
	rm -rf $(BUILD)

-include $(OBJ:.o=.d) $(BUILD)/gen_dataset.d
