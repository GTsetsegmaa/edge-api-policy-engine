# Edge API policy engine. Requires JDK 17+ and GNU Make.
JAVAC  = javac
JFLAGS = -Xlint:all -Werror
BUILD  = build
TRACES = clean ratelimit bola schema mixed edge-cases clock-skew

.PHONY: all test show clean

all: $(BUILD)/Main.class

$(BUILD)/Main.class: Main.java EdgePolicy.java
	@mkdir -p $(BUILD)
	$(JAVAC) $(JFLAGS) -d $(BUILD) Main.java EdgePolicy.java

# Run every trace and diff its decisions against expected/<trace>.out.
test: all
	@fail=0; for t in $(TRACES); do \
	    if java -cp $(BUILD) Main traces/$$t.trace | diff -u expected/$$t.out - > /dev/null; then \
	        printf 'PASS  %s\n' "$$t"; \
	    else \
	        printf 'FAIL  %s\n' "$$t"; \
	        java -cp $(BUILD) Main traces/$$t.trace | diff -u expected/$$t.out -; fail=1; \
	    fi; \
	done; exit $$fail

# Print the decisions for every trace.
show: all
	@for t in $(TRACES); do echo "== traces/$$t.trace"; java -cp $(BUILD) Main traces/$$t.trace; echo; done

clean:
	rm -rf $(BUILD)
