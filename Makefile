PYTHON ?= python3
export PYTHONPATH := src

run:            ## build the image, run tests and the end-to-end demo
	docker build -t voiceaudit . && docker run --rm voiceaudit

local:          ## same demo without Docker (needs Python 3.11+)
	$(PYTHON) -m voiceaudit demo

test:           ## install pinned test tools first: pip install -r requirements-dev.txt
	$(PYTHON) -m pytest -q

serve:
	$(PYTHON) -m voiceaudit serve
