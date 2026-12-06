CXX      ?= g++
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -Wpedantic
CPPFLAGS ?= -Iinclude
OPENMP_FLAGS ?= -fopenmp -DUSE_OPENMP

BUILD := build
SRC_SEQ := $(filter-out src/parallel.cpp,$(wildcard src/*.cpp))
SRC_OMP := $(wildcard src/*.cpp)
OBJ_SEQ := $(patsubst src/%.cpp,$(BUILD)/seq/%.o,$(SRC_SEQ))
OBJ_OMP := $(patsubst src/%.cpp,$(BUILD)/omp/%.o,$(SRC_OMP))

PHASE1_COMMIT   ?= phase1
PHASE1_WORKTREE ?= /tmp/phase1-worktree
PHASE1_BIN      ?= $(PHASE1_WORKTREE)/build/log_analyzer

.PHONY: all clean test test-sequential test-parallel compare verify benchmark \
        benchmark-quick benchmark-parallel recompute-parallel sanitize \
        sanitize-test sanitize-omp sanitize-test-omp tsan tsan-test \
        phase1-worktree recheck-baseline package

all: $(BUILD)/log_analyzer $(BUILD)/log_analyzer_omp $(BUILD)/gen_dataset

$(BUILD)/log_analyzer: $(OBJ_SEQ)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/log_analyzer_omp: $(OBJ_OMP)
	$(CXX) $(CXXFLAGS) $(OPENMP_FLAGS) $^ -o $@

$(BUILD)/gen_dataset: $(BUILD)/util.o $(BUILD)/gen_dataset.o
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/seq/%.o: src/%.cpp | $(BUILD)
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/omp/%.o: src/%.cpp | $(BUILD)
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(OPENMP_FLAGS) -MMD -MP -c $< -o $@

$(BUILD)/util.o: src/util.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/gen_dataset.o: tools/gen_dataset.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD):
	mkdir -p $@

test: test-sequential test-parallel

test-sequential: all
	python3 tests/run_tests.py

test-parallel: all
	LOG_ANALYZER_BIN=$(BUILD)/log_analyzer_omp python3 tests/run_tests.py

compare: all
	python3 tests/compare_parallel.py

verify: test compare

benchmark: all
	python3 scripts/benchmark.py

benchmark-quick: all
	python3 scripts/benchmark.py --records 100000,1000000 --runs 3 --warmups 1

benchmark-parallel: all
	python3 scripts/benchmark_parallel.py

recompute-parallel:
	python3 scripts/recompute_parallel_metrics.py

phase1-worktree:
	git worktree add --detach $(PHASE1_WORKTREE) $(PHASE1_COMMIT)
	$(MAKE) -C $(PHASE1_WORKTREE) -j4

recheck-baseline: all
	@test -x "$(PHASE1_BIN)" || { \
		echo "missing $(PHASE1_BIN); run 'make phase1-worktree' first"; exit 2; }
	python3 scripts/recheck_phase1_baseline.py --phase1-binary "$(PHASE1_BIN)"

package:
	python3 scripts/package.py

sanitize: | $(BUILD)
	$(CXX) $(CPPFLAGS) -O1 -g -std=c++17 -Wall -Wextra -fsanitize=address,undefined \
		$(SRC_SEQ) -o $(BUILD)/log_analyzer_asan

sanitize-omp: | $(BUILD)
	$(CXX) $(CPPFLAGS) -O1 -g -std=c++17 -Wall -Wextra -fsanitize=address,undefined \
		$(OPENMP_FLAGS) $(SRC_OMP) -o $(BUILD)/log_analyzer_omp_asan

sanitize-test: sanitize $(BUILD)/gen_dataset
	LOG_ANALYZER_BIN=$(BUILD)/log_analyzer_asan python3 tests/run_tests.py

sanitize-test-omp: sanitize-omp $(BUILD)/gen_dataset
	LOG_ANALYZER_BIN=$(BUILD)/log_analyzer_omp_asan python3 tests/run_tests.py

tsan: | $(BUILD)
	$(CXX) $(CPPFLAGS) -O1 -g -std=c++17 -Wall -Wextra -fsanitize=thread \
		$(OPENMP_FLAGS) $(SRC_OMP) -o $(BUILD)/log_analyzer_omp_tsan

tsan-test: tsan $(BUILD)/gen_dataset
	TSAN_OPTIONS=halt_on_error=1 \
		LOG_ANALYZER_BIN=$(BUILD)/log_analyzer_omp_tsan python3 tests/run_tests.py

clean:
	rm -rf $(BUILD)

-include $(OBJ_SEQ:.o=.d) $(OBJ_OMP:.o=.d) \
         $(BUILD)/util.d $(BUILD)/gen_dataset.d
