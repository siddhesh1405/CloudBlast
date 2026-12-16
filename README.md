# CloudBlast artefact

## Prerequisites

Use Python 3 and the Node version specified in dashboard/.nvmrc. The Python requirements pin the reviewed dependencies. The frontend build uses the npm lockfile.

From this directory:

~~~sh
python3 -m pip install -r discovery/requirements-dev.txt
(cd dashboard && npm ci && npm run build)
~~~

## Offline dashboard demo

From the artefact directory:

~~~sh
cd discovery
python3 run_demo.py --dashboard-bundle --output monitoring/demo/live.json
python3 dashboard_server.py --report monitoring/demo/live.json --scan-interval-seconds 0 --port 8010
~~~

Open http://127.0.0.1:8010. This serves generated synthetic evidence. For an authorised read-only AWS demo, use the separate configuration manual.

## Tests and evaluation

From the artefact directory:

~~~sh
cd discovery
PYTHONPATH=. python3 -m pytest -q -p no:cacheprovider . ../tests
PYTHONPATH=. python3 ../tests/run_detection_matrix.py
python3 run_impact_evaluation.py
python3 run_generalization_evaluation.py
python3 run_scenario_analysis.py --scenario scenarios/resource_failure.json --graph scenarios/example_graph.json
~~~

Evaluation runners write generated reports under discovery/monitoring. The legacy discovery and diagnosis helpers can use a locally generated dependency_map.json. The distributed scenario graph supports the offline scenario runner.
