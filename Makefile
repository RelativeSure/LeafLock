.PHONY: help up down restart logs ps clean rm clean-caches e2e

COMPOSE ?= docker compose

help:
	@echo "LeafLock helper targets:"
	@echo "  make up       # docker compose up --build"
	@echo "  make down     # docker compose down"
	@echo "  make restart  # rebuild and restart the stack"
	@echo "  make logs     # follow logs for all services"
	@echo "  make ps       # list running containers"
	@echo "  make clean    # down + remove volumes"
	@echo "  make rm       # remove stopped containers created by compose"
	@echo "  make clean-caches # remove local build/tool caches"
	@echo "  make e2e      # Playwright end-to-end tests against the running stack (run make up first)"

up:
	$(COMPOSE) up --build

down:
	$(COMPOSE) down

restart:
	$(COMPOSE) down
	$(COMPOSE) up --build

logs:
	$(COMPOSE) logs -f

ps:
	$(COMPOSE) ps

clean:
	$(COMPOSE) down -v

rm:
	$(COMPOSE) rm -sf

# Runs in the Playwright image on the frontend container's network, so nothing is installed locally.
# Reports land in frontend/test-results and frontend/playwright-report. The whole run is capped at 15 minutes.
PLAYWRIGHT_IMAGE ?= mcr.microsoft.com/playwright:v1.66.1-noble
e2e:
	docker run --rm --network container:leaflock-frontend -e CI \
		-v "$(CURDIR)/frontend:/src:ro" \
		-v "$(CURDIR)/frontend/test-results:/out/test-results" \
		-v "$(CURDIR)/frontend/playwright-report:/out/playwright-report" \
		-e PLAYWRIGHT_HTML_OUTPUT_DIR=/out/playwright-report \
		$(PLAYWRIGHT_IMAGE) timeout 900 sh -c '\
			mkdir /w && cd /src && tar cf - --exclude=./node_modules --exclude=./test-results \
				--exclude=./playwright-report --exclude=./tests/e2e/.auth . | tar xf - -C /w && cd /w && \
			npx -y pnpm@10.24.0 install --frozen-lockfile >/dev/null && \
			PLAYWRIGHT_BASE_URL=http://localhost:80 npx -y pnpm@10.24.0 test:e2e --output=/out/test-results'

clean-caches:
	@echo "Cleaning local caches (Playwright, pnpm, go, npm, docker, apt)..."
	rm -rf $$HOME/.cache/ms-playwright $$HOME/.cache/pnpm $$HOME/.cache/pre-commit $$HOME/.cache/act $$HOME/.cache/go-build 2>/dev/null || true
	rm -rf $$HOME/.cache/actcache $$HOME/.cache/uv $$HOME/.cache/claude-cli-nodejs $$HOME/.cache/google-chrome 2>/dev/null || true
	go clean -cache -modcache >/dev/null 2>&1 || true
	npm cache clean --force >/dev/null 2>&1 || true
	docker system prune -af --volumes >/dev/null 2>&1 || true
	sudo apt-get clean >/dev/null 2>&1 || true
	@echo "Cache cleanup complete."
