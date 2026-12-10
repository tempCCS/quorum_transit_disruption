PYTHON ?= python3
BLOCKS ?= 6

.PHONY: scion plot figure3 figure5 figure6 planner providers wan
.DELETE_ON_ERROR:

scion:
	bash run-local-scion.sh --blocks $(BLOCKS)

plot:
	@test -n "$(RESULTS)" && test -f "$(RESULTS)/schedule.json" && test -x "$(RESULTS)/../venv/bin/python" || { echo 'Set RESULTS to the results directory printed by a scored local run.' >&2; exit 2; }
	"$(RESULTS)/../venv/bin/python" -m pip --disable-pip-version-check install -r cloud-quorum/requirements-plot.txt
	"$(RESULTS)/../venv/bin/python" cloud-quorum/plot_local.py "$(RESULTS)"

figure3: | build
	$(PYTHON) -m pip --disable-pip-version-check install -r cloud-quorum/requirements-plot.txt
	$(PYTHON) observer-planner/committees/figure.py --recompute build/figure3/costs.pdf

figure5:
	bash run-local-scion.sh --figure5

figure6:
	bash run-local-scion.sh --figure6

planner: | build
	$(PYTHON) observer-planner/scale.py --sizes 10 100 --seeds 17 --out build/scale.json

providers: | build
	$(PYTHON) observer-planner/committees/contracts.py build/figure3
	$(PYTHON) observer-planner/committees/provider_graph.py --concentration > build/concentration.json.tmp
	mv build/concentration.json.tmp build/concentration.json

wan: | build
	$(PYTHON) wan-tail/atlas.py
	$(PYTHON) wan-tail/quantiles.py > build/timers.json.tmp
	mv build/timers.json.tmp build/timers.json

build:
	mkdir -p build
