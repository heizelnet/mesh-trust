MODULES = agent correlator

.PHONY: all generate build clean $(MODULES)

all: $(MODULES)

$(MODULES):
	$(MAKE) -C $@

generate:
	@for mod in $(MODULES); do $(MAKE) -C $$mod generate 2>/dev/null || true; done

build:
	@for mod in $(MODULES); do $(MAKE) -C $$mod build; done

clean:
	@for mod in $(MODULES); do $(MAKE) -C $$mod clean; done
