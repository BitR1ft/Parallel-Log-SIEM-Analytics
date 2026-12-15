CXX      ?= g++
MPI_CXX  ?= mpicxx
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -Wpedantic
CPPFLAGS ?= -Iinclude
OPENMP_FLAGS ?= -fopenmp -DUSE_OPENMP
MPI_FLAGS ?= -DUSE_MPI

BUILD := build
SRC_COMMON := $(filter-out src/main.cpp src/parallel.cpp src/mpi.cpp src/mpi_main.cpp,$(wildcard src/*.cpp))
SRC_SEQ := $(SRC_COMMON) src/main.cpp
SRC_OMP := $(SRC_COMMON) src/main.cpp src/parallel.cpp
SRC_MPI := $(SRC_COMMON) src/mpi.cpp src/mpi_main.cpp
SRC_HYBRID := $(SRC_MPI)
OBJ_SEQ := $(patsubst src/%.cpp,$(BUILD)/seq/%.o,$(SRC_SEQ))
OBJ_OMP := $(patsubst src/%.cpp,$(BUILD)/omp/%.o,$(SRC_OMP))
OBJ_MPI := $(patsubst src/%.cpp,$(BUILD)/mpi/%.o,$(SRC_MPI))
OBJ_HYBRID := $(patsubst src/%.cpp,$(BUILD)/hybrid/%.o,$(SRC_HYBRID))

HAVE_MPI := $(shell command -v $(MPI_CXX) 2>/dev/null)
ifneq ($(HAVE_MPI),)
MPI_TARGETS := $(BUILD)/log_analyzer_mpi $(BUILD)/log_analyzer_hybrid
MPI_TESTS := test-mpi compare-mpi test-hybrid
else
MPI_TARGETS :=
MPI_TESTS :=
endif

PHASE1_COMMIT   ?= phase1
PHASE1_WORKTREE ?= /tmp/phase1-worktree
PHASE1_BIN      ?= $(PHASE1_WORKTREE)/build/log_analyzer
MPI_RANKS       ?= 2
MPI_WRAPPER     := tests/mpi_wrapper.sh

LATEX           ?= pdflatex
REPORT_DIR      := docs
REPORT          := $(REPORT_DIR)/final_report.pdf
REPORT_ASSETS   := $(REPORT_DIR)/phase4_demo_table.tex $(REPORT_DIR)/phase4_demo_chart.tex
DEMO_RECORDS    ?= 5000000
DEMO_RUNS       ?= 3
DEMO_CONFIGS    ?= sequential,openmp-2,openmp-4,openmp-8,mpi-2,mpi-4,mpi-8,hybrid-2x4

.PHONY: all clean test test-sequential test-parallel compare verify benchmark \
        benchmark-quick benchmark-parallel benchmark-mpi plot-mpi \
        recompute-parallel recompute-mpi sanitize sanitize-test sanitize-omp \
        sanitize-test-omp sanitize-mpi sanitize-test-mpi sanitize-hybrid \
        sanitize-test-hybrid tsan tsan-test phase1-worktree recheck-baseline \
        demo demo-quick report report-assets report-clean package gui test-gui \
        $(MPI_TESTS)

all: $(BUILD)/log_analyzer $(BUILD)/log_analyzer_omp $(BUILD)/gen_dataset $(MPI_TARGETS)

$(BUILD)/log_analyzer: $(OBJ_SEQ)
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/log_analyzer_omp: $(OBJ_OMP)
	$(CXX) $(CXXFLAGS) $(OPENMP_FLAGS) $^ -o $@

$(BUILD)/log_analyzer_mpi: $(OBJ_MPI)
	$(MPI_CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/log_analyzer_hybrid: $(OBJ_HYBRID)
	$(MPI_CXX) $(CXXFLAGS) $(OPENMP_FLAGS) $^ -o $@

$(BUILD)/gen_dataset: $(BUILD)/util.o $(BUILD)/gen_dataset.o
	$(CXX) $(CXXFLAGS) $^ -o $@

$(BUILD)/seq/%.o: src/%.cpp | $(BUILD)
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/omp/%.o: src/%.cpp | $(BUILD)
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(OPENMP_FLAGS) -MMD -MP -c $< -o $@

$(BUILD)/mpi/%.o: src/%.cpp | $(BUILD)
	@mkdir -p $(dir $@)
	$(MPI_CXX) $(CPPFLAGS) $(CXXFLAGS) $(MPI_FLAGS) -MMD -MP -c $< -o $@

$(BUILD)/hybrid/%.o: src/%.cpp | $(BUILD)
	@mkdir -p $(dir $@)
	$(MPI_CXX) $(CPPFLAGS) $(CXXFLAGS) $(MPI_FLAGS) $(OPENMP_FLAGS) -MMD -MP -c $< -o $@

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

test-mpi: all
	MPI_RANKS=$(MPI_RANKS) LOG_ANALYZER_MPI_BIN=$(BUILD)/log_analyzer_mpi \
		LOG_ANALYZER_BIN=$(MPI_WRAPPER) python3 tests/run_tests.py

test-hybrid: all
	OMP_NUM_THREADS=2 MPI_RANKS=$(MPI_RANKS) \
		LOG_ANALYZER_MPI_BIN=$(BUILD)/log_analyzer_hybrid \
		LOG_ANALYZER_BIN=$(MPI_WRAPPER) python3 tests/run_tests.py

compare: all
	python3 tests/compare_parallel.py

compare-mpi: all
	python3 tests/compare_mpi.py --ranks 1,2,4,8 \
		--hybrid 1x4,2x2,4x2,2x4 \
		--mpi-binary $(BUILD)/log_analyzer_mpi

verify: test compare $(MPI_TESTS)

gui: all
	python3 scripts/gui.py

test-gui: all
	python3 tests/test_gui.py

benchmark: all
	python3 scripts/benchmark.py

benchmark-quick: all
	python3 scripts/benchmark.py --records 100000,1000000 --runs 3 --warmups 1

benchmark-parallel: all
	python3 scripts/benchmark_parallel.py

benchmark-mpi: all
	python3 scripts/benchmark_mpi.py

plot-mpi:
	python3 scripts/plot_phase3.py

recompute-parallel:
	python3 scripts/recompute_parallel_metrics.py

recompute-mpi:
	python3 scripts/recompute_mpi_metrics.py

phase1-worktree:
	git worktree add --detach $(PHASE1_WORKTREE) $(PHASE1_COMMIT)
	$(MAKE) -C $(PHASE1_WORKTREE) -j4

recheck-baseline: all
	@test -x "$(PHASE1_BIN)" || { \
		echo "missing $(PHASE1_BIN); run 'make phase1-worktree' first"; exit 2; }
	python3 scripts/recheck_phase1_baseline.py --phase1-binary "$(PHASE1_BIN)"

demo: all
	python3 scripts/demo_phase4.py --records $(DEMO_RECORDS) --runs $(DEMO_RUNS) \
		--configs "$(DEMO_CONFIGS)"

demo-quick: all
	python3 scripts/demo_phase4.py --records 1000000 --runs 1 --warmups 1 \
		--configs sequential,openmp-2,mpi-2,hybrid-2x2 --output-dir results/tmp

report-assets:
	python3 scripts/make_report_assets.py

report: report-assets
	cd $(REPORT_DIR) && $(LATEX) -interaction=nonstopmode -halt-on-error final_report.tex
	cd $(REPORT_DIR) && $(LATEX) -interaction=nonstopmode -halt-on-error final_report.tex
	@echo "wrote $(REPORT)"

report-clean:
	rm -f $(REPORT_DIR)/final_report.aux $(REPORT_DIR)/final_report.log \
		$(REPORT_DIR)/final_report.out $(REPORT_DIR)/final_report.toc

package:
	python3 scripts/package.py

sanitize: | $(BUILD)
	$(CXX) $(CPPFLAGS) -O1 -g -std=c++17 -Wall -Wextra -fsanitize=address,undefined \
		$(SRC_SEQ) -o $(BUILD)/log_analyzer_asan

sanitize-omp: | $(BUILD)
	$(CXX) $(CPPFLAGS) -O1 -g -std=c++17 -Wall -Wextra -fsanitize=address,undefined \
		$(OPENMP_FLAGS) $(SRC_OMP) -o $(BUILD)/log_analyzer_omp_asan

sanitize-mpi: | $(BUILD)
	$(MPI_CXX) $(CPPFLAGS) -O1 -g -std=c++17 -Wall -Wextra -fsanitize=address,undefined \
		$(MPI_FLAGS) $(SRC_MPI) -o $(BUILD)/log_analyzer_mpi_asan

sanitize-hybrid: | $(BUILD)
	$(MPI_CXX) $(CPPFLAGS) -O1 -g -std=c++17 -Wall -Wextra -fsanitize=address,undefined \
		$(MPI_FLAGS) $(OPENMP_FLAGS) $(SRC_HYBRID) -o $(BUILD)/log_analyzer_hybrid_asan

sanitize-test: sanitize $(BUILD)/gen_dataset
	LOG_ANALYZER_BIN=$(BUILD)/log_analyzer_asan python3 tests/run_tests.py

sanitize-test-omp: sanitize-omp $(BUILD)/gen_dataset
	LOG_ANALYZER_BIN=$(BUILD)/log_analyzer_omp_asan python3 tests/run_tests.py

sanitize-test-mpi: sanitize-mpi $(BUILD)/gen_dataset
	ASAN_OPTIONS=detect_leaks=0 MPI_RANKS=2 \
		LOG_ANALYZER_MPI_BIN=$(BUILD)/log_analyzer_mpi_asan \
		LOG_ANALYZER_BIN=$(MPI_WRAPPER) python3 tests/run_tests.py

sanitize-test-hybrid: sanitize-hybrid $(BUILD)/gen_dataset
	ASAN_OPTIONS=detect_leaks=0 OMP_NUM_THREADS=2 MPI_RANKS=2 \
		LOG_ANALYZER_MPI_BIN=$(BUILD)/log_analyzer_hybrid_asan \
		LOG_ANALYZER_BIN=$(MPI_WRAPPER) python3 tests/run_tests.py

tsan: | $(BUILD)
	$(CXX) $(CPPFLAGS) -O1 -g -std=c++17 -Wall -Wextra -fsanitize=thread \
		$(OPENMP_FLAGS) $(SRC_OMP) -o $(BUILD)/log_analyzer_omp_tsan

tsan-test: tsan $(BUILD)/gen_dataset
	TSAN_OPTIONS=halt_on_error=1 \
		LOG_ANALYZER_BIN=$(BUILD)/log_analyzer_omp_tsan python3 tests/run_tests.py

clean:
	rm -rf $(BUILD)

-include $(OBJ_SEQ:.o=.d) $(OBJ_OMP:.o=.d) $(OBJ_MPI:.o=.d) \
         $(OBJ_HYBRID:.o=.d) $(BUILD)/util.d $(BUILD)/gen_dataset.d
