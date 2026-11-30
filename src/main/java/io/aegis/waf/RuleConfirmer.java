package io.aegis.waf;

import com.google.re2j.Matcher;
import io.aegis.regex.LazyDfa.Answer;
import java.nio.CharBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.function.LongSupplier;

/**
 * Decides whether a candidate rule really matches, with Suricata's positional semantics.
 *
 * <p>Holds the per-request scratch state: the end of the previous match in each view, which
 * relative conditions measure from, and the time budget. One instance serves one request on one
 * thread.
 *
 * <p>A content may occur several times, and a later relative condition can fail for the first
 * occurrence yet hold for the second. So each step tries its occurrences in turn and recurses into
 * the rest of the rule, undoing its position when the rest fails. Regular expressions take their
 * first match only: they are linear-time, and chasing every match would not be.
 */
final class RuleConfirmer {

    private final RequestViews views;
    private final long deadlineNanos;
    private final LongSupplier nanoClock;
    private final int[] previousEnd;
    private boolean outOfTime;

    RuleConfirmer(RequestViews views, int viewCount, long deadlineNanos, LongSupplier nanoClock) {
        this.views = views;
        this.deadlineNanos = deadlineNanos;
        this.nanoClock = nanoClock;
        this.previousEnd = new int[viewCount];
    }

    /**
     * True once the budget is spent. The clock is read only here, and callers ask between rules and
     * between occurrences, never per byte. The answer is latched: time does not run backwards.
     */
    boolean outOfTime() {
        if (!outOfTime) {
            outOfTime = nanoClock.getAsLong() - deadlineNanos > 0;
        }
        return outOfTime;
    }

    /** False also when time ran out mid-rule: an undecided rule is not reported as matched. */
    boolean matches(CompiledRule rule) {
        Arrays.fill(previousEnd, 0);
        return holdsFrom(rule.steps(), 0);
    }

    private boolean holdsFrom(List<Step> steps, int index) {
        if (index == steps.size()) {
            return true;
        }
        return switch (steps.get(index)) {
            case ContentStep content -> contentHolds(steps, index, content);
            case PcreStep pcre -> pcreHolds(steps, index, pcre);
            case SizeStep size -> size.holdsFor(views.get(size.viewId())) && holdsFrom(steps, index + 1);
            case DataAtStep dataAt -> dataAt.match().holds(views.get(dataAt.viewId()).length(), previousEnd[dataAt.viewId()])
                    && holdsFrom(steps, index + 1);
            case ByteTestStep byteTest -> byteTest.match().test().holds(views.get(byteTest.viewId()), previousEnd[byteTest.viewId()])
                    && holdsFrom(steps, index + 1);
        };
    }

    private boolean contentHolds(List<Step> steps, int index, ContentStep step) {
        int view = step.viewId();
        String text = views.get(view);
        int latest = step.latestStart(previousEnd[view], text.length());
        int start = step.indexIn(text, step.earliestStart(previousEnd[view], text.length()), latest);
        if (step.negated()) {
            return start < 0 && holdsFrom(steps, index + 1);
        }
        int endBefore = previousEnd[view];
        boolean occurrenceMatters = laterStepIsRelative(steps, index, view);
        while (start >= 0) {
            previousEnd[view] = start + step.length();
            if (holdsFrom(steps, index + 1)) {
                return true;
            }
            previousEnd[view] = endBefore;
            if (!occurrenceMatters || outOfTime()) {
                return false;
            }
            start = step.indexIn(text, start + 1, latest);
        }
        return false;
    }

    /**
     * True when a step after {@code index} reads where a match on {@code view} ended. Only a
     * relative step on the same view does; every other step gives the same answer whichever
     * occurrence came before it, so retrying the next occurrence cannot change the outcome. Without
     * this check, a rule such as {@code content:"="; pcre:"/.../"} reruns its regex over the whole
     * view once per {@code =}, which is quadratic in the body size.
     */
    private static boolean laterStepIsRelative(List<Step> steps, int index, int view) {
        for (int later = index + 1; later < steps.size(); later++) {
            Step step = steps.get(later);
            boolean relative = switch (step) {
                case ContentStep content -> content.match().isRelative();
                case PcreStep pcre -> pcre.match().relative();
                case SizeStep size -> false;
                case DataAtStep dataAt -> dataAt.match().relative();
                case ByteTestStep byteTest -> byteTest.match().test().relative();
            };
            if (relative && step.viewId() == view) {
                return true;
            }
        }
        return false;
    }

    private boolean pcreHolds(List<Step> steps, int index, PcreStep step) {
        int view = step.viewId();
        String text = views.get(view);
        // A relative regex runs on the rest of the view, as Suricata runs it, so ^ anchors right
        // after the previous match.
        int from = step.match().relative() ? previousEnd[view] : 0;
        if (from > text.length()) {
            return step.negated() && holdsFrom(steps, index + 1);
        }
        Answer quick = step.dfa().map(dfa -> dfa.search(text, from)).orElse(Answer.UNKNOWN);
        if (quick == Answer.NO_MATCH) {
            return step.negated() && holdsFrom(steps, index + 1);
        }
        boolean needEnd = !step.negated() && laterStepIsRelative(steps, index, view);
        if (quick == Answer.MATCH && !needEnd) {
            return !step.negated() && holdsFrom(steps, index + 1);
        }
        // RE2/J: when the DFA could not answer, or to learn where the match ends.
        // CharBuffer.wrap is a view of the text, not a copy.
        Matcher matcher = step.pattern().matcher(from == 0 ? text : CharBuffer.wrap(text, from, text.length()));
        boolean found = matcher.find();
        if (step.negated()) {
            return !found && holdsFrom(steps, index + 1);
        }
        if (!found) {
            return false;
        }
        int endBefore = previousEnd[view];
        previousEnd[view] = from + matcher.end();
        if (holdsFrom(steps, index + 1)) {
            return true;
        }
        previousEnd[view] = endBefore;
        return false;
    }
}
