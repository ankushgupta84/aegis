package io.aegis.waf;

import io.aegis.http.RequestBuffers;
import io.aegis.rules.RuleSet;
import io.aegis.rules.SuricataRule;
import io.aegis.rules.Transform;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.List;
import java.util.Objects;
import java.util.function.IntPredicate;
import java.util.function.LongSupplier;

/**
 * Runs Suricata rules against a request: one multi-pattern pass per view picks the candidate
 * rules, and only candidates are confirmed in full.
 *
 * <p>Immutable once compiled, so one engine is shared by every thread and every route; all
 * per-request state lives in objects created inside {@link #match}. Rule policy (mode, score,
 * exemptions) is not here: the caller passes in which rules are enabled.
 */
public final class RuleEngine {

    private final List<CompiledRule> rules;
    private final List<ViewKey> views;
    /** Indexed by view id; null for a view no rule's fast pattern lives in. */
    private final List<ViewPrefilter> prefilters;
    /** Rules with no non-negated content: nothing to prefilter on, so every request is a candidate. */
    private final BitSet alwaysCandidates;

    private RuleEngine(List<CompiledRule> rules, List<ViewKey> views,
            List<ViewPrefilter> prefilters, BitSet alwaysCandidates) {
        this.rules = rules;
        this.views = views;
        this.prefilters = prefilters;
        this.alwaysCandidates = alwaysCandidates;
    }

    /** Compiles the active rules of every set. A rule's index is its position across the sets, in order. */
    public static RuleEngine compile(List<RuleSet> ruleSets) {
        RuleCompiler compiler = new RuleCompiler();
        List<CompiledRule> rules = new ArrayList<>();
        for (RuleSet ruleSet : ruleSets) {
            for (SuricataRule rule : ruleSet.activeRules()) {
                rules.add(compiler.compile(rule, ruleSet.name()));
            }
        }
        List<ViewKey> views = new ArrayList<>(compiler.views());
        int[] prefilterViewOf = prefilterViews(views);
        return new RuleEngine(rules, List.copyOf(views), buildPrefilters(rules, views.size(), prefilterViewOf),
                alwaysCandidates(rules));
    }

    /**
     * Maps each view to the view its fast patterns are scanned in: the same buffer and transforms
     * with {@code to_lowercase} left out, appended to {@code views} if no rule uses it directly.
     *
     * <p>Why: the prefilter already folds ASCII case, and leaving out {@code to_lowercase} changes
     * a view only in ASCII case. Lowercasing makes no {@code %}, {@code +} or whitespace, and URL
     * decoding reads hex digits in either case, so each later transform gives the same text up to
     * case. Rules on {@code http.request_body} and {@code http.request_body; to_lowercase} then
     * share one automaton and one pass over the body, and the lowercased copy is built only if a
     * candidate needs it. Confirmation still runs on the rule's own view.
     */
    private static int[] prefilterViews(List<ViewKey> views) {
        int compiledViews = views.size();
        int[] prefilterViewOf = new int[compiledViews];
        for (int view = 0; view < compiledViews; view++) {
            ViewKey key = views.get(view);
            ViewKey folded = new ViewKey(key.buffer(),
                    key.transforms().stream().filter(t -> t != Transform.TO_LOWERCASE).toList());
            int id = views.indexOf(folded);
            if (id < 0) {
                views.add(folded);
                id = views.size() - 1;
            }
            prefilterViewOf[view] = id;
        }
        return prefilterViewOf;
    }

    /**
     * Returns the enabled rules that match the request.
     *
     * <p>The budget covers confirmation only, and starts once the prefilter has picked the
     * candidates. The prefilter is a single pass per view, linear in the request's size and capped
     * by the body scan limit, so it needs no budget. Confirmation is where crafted input can
     * multiply the work (occurrences times candidate rules), and that is what the budget bounds.
     *
     * @param ruleEnabled false for a rule index to skip it without evaluating it
     * @param budgetNanos how far {@code nanoClock} may advance during confirmation before
     *                    evaluation stops and the result says so
     */
    public MatchResult match(RequestBuffers buffers, IntPredicate ruleEnabled, long budgetNanos, LongSupplier nanoClock) {
        if (budgetNanos < 0) {
            throw new IllegalArgumentException("budget must not be negative: " + budgetNanos);
        }
        RequestViews requestViews = new RequestViews(buffers, views);
        BitSet candidates = findCandidates(requestViews);
        long start = nanoClock.getAsLong();
        long deadline = budgetNanos > Long.MAX_VALUE - start ? Long.MAX_VALUE : start + budgetNanos;
        RuleConfirmer confirmer = new RuleConfirmer(requestViews, views.size(), deadline, nanoClock);
        int[] matched = new int[candidates.cardinality()];
        int matchedCount = 0;
        for (int rule = candidates.nextSetBit(0); rule >= 0; rule = candidates.nextSetBit(rule + 1)) {
            if (confirmer.outOfTime()) {
                break;
            }
            if (ruleEnabled.test(rule) && confirmer.matches(rules.get(rule))) {
                matched[matchedCount++] = rule;
            }
        }
        return new MatchResult(Arrays.copyOf(matched, matchedCount), confirmer.outOfTime());
    }

    public int ruleCount() {
        return rules.size();
    }

    public CompiledRule rule(int index) {
        return rules.get(index);
    }

    /** How many rules are evaluated on every request because they have no content to prefilter on. */
    public int rulesWithoutPrefilter() {
        return alwaysCandidates.cardinality();
    }

    /** How many views the prefilter scans, for tests. */
    int prefilterViewCount() {
        return (int) prefilters.stream().filter(Objects::nonNull).count();
    }

    /** Approximate bytes held by the prefilter tables, for capacity planning and tests. */
    long prefilterBytes() {
        return prefilters.stream().filter(Objects::nonNull).mapToLong(ViewPrefilter::approximateBytes).sum();
    }

    private BitSet findCandidates(RequestViews requestViews) {
        BitSet candidates = (BitSet) alwaysCandidates.clone();
        for (int view = 0; view < prefilters.size(); view++) {
            ViewPrefilter prefilter = prefilters.get(view);
            if (prefilter != null) {
                prefilter.markCandidates(requestViews.get(view), candidates);
            }
        }
        return candidates;
    }

    private static List<ViewPrefilter> buildPrefilters(List<CompiledRule> rules, int viewCount, int[] prefilterViewOf) {
        List<List<String>> patterns = new ArrayList<>();
        List<List<Integer>> owners = new ArrayList<>();
        for (int view = 0; view < viewCount; view++) {
            patterns.add(new ArrayList<>());
            owners.add(new ArrayList<>());
        }
        for (int rule = 0; rule < rules.size(); rule++) {
            ContentStep fast = rules.get(rule).fastPattern().orElse(null);
            if (fast != null) {
                int view = prefilterViewOf[fast.viewId()];
                patterns.get(view).add(fast.match().pattern());
                owners.get(view).add(rule);
            }
        }
        List<ViewPrefilter> prefilters = new ArrayList<>();
        for (int view = 0; view < viewCount; view++) {
            prefilters.add(patterns.get(view).isEmpty() ? null : new ViewPrefilter(patterns.get(view), owners.get(view)));
        }
        return prefilters;
    }

    private static BitSet alwaysCandidates(List<CompiledRule> rules) {
        BitSet always = new BitSet(rules.size());
        for (int rule = 0; rule < rules.size(); rule++) {
            if (rules.get(rule).fastPattern().isEmpty()) {
                always.set(rule);
            }
        }
        return always;
    }
}
