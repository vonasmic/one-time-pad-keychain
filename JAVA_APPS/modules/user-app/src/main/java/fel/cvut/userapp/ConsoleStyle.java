package fel.cvut.userapp;

import fel.cvut.terminal.AppLogging;

import java.io.FileDescriptor;
import java.util.Locale;

/**
 * Semantic terminal styling for the UserApp console.
 *
 * <p>Color marks the relevant outcome only: green for {@code COMMAND: result}
 * success, red for a failure or a pairing-key MUST, yellow for a warning,
 * cyan for a hex payload and for the prompt itself. Command names are white
 * so the menu stays readable. Other UserApp text is light grey so typed input
 * stays the terminal default and is easy to tell from a response.
 * Group labels stay bold blue so the command list is a landmark under
 * the last result. Command outcomes print as {@code COMMAND: result}.
 * Standard ANSI colors follow the terminal theme.
 *
 * <p>Color is off when the stream is not a terminal, {@code TERM=dumb}, or
 * {@code NO_COLOR} / {@code USERAPP_NO_COLOR} is non-empty. {@code FORCE_COLOR}
 * (any value other than {@code 0} or {@code false}) turns color back on, including
 * over {@code NO_COLOR}.
 * Bold and dim stay available when {@code NO_COLOR} is set on a terminal.
 */
final class ConsoleStyle {

    static final int COMMAND_INTERFACE_VERSION = 2;

    private static final String RESET = "\u001B[0m";
    private static final String BOLD = "\u001B[1m";
    private static final String DIM = "\u001B[2m";
    private static final String UNDERLINE = "\u001B[4m";
    private static final String RED = "\u001B[31m";
    private static final String GREEN = "\u001B[32m";
    private static final String YELLOW = "\u001B[33m";
    private static final String BLUE = "\u001B[34m";
    private static final String CYAN = "\u001B[36m";
    private static final String GREY = "\u001B[37m";
    private static final String WHITE = "\u001B[97m";

    private static final int LABEL_WIDTH = 12;
    private static final int HELP_WIDTH = 20;
    private static final String RULE = "─".repeat(44);

    private static final ConsoleStyle OUT = detect(FileDescriptor.out, 1);
    private static final ConsoleStyle ERR = detect(FileDescriptor.err, 2);

    private final boolean color;
    private final boolean style;

    private ConsoleStyle(boolean color, boolean style) {
        this.color = color;
        this.style = style;
    }

    static void rule() {
        AppLogging.terminalOut().println(OUT.paint(RULE, DIM, false, false));
    }

    static void menuTitle(String title) {
        AppLogging.terminalOut().println(OUT.paint(title, WHITE, true, false));
    }

    static void menuRow(String group, String commands) {
        AppLogging.terminalOut().print(OUT.paint(String.format("%-" + LABEL_WIDTH + "s", group), BLUE, true, false));
        AppLogging.terminalOut().println(OUT.paint(commands, WHITE, false, false));
    }

    static void prompt(String text) {
        AppLogging.terminalOut().print(OUT.paintPrompt(text));
        AppLogging.terminalOut().flush();
    }

    static void section(String name) {
        AppLogging.terminalOut().println(OUT.paint(name, GREY, true, false));
    }

    static void helpItem(String command, String explanation) {
        AppLogging.terminalOut().print(OUT.plain("  "));
        AppLogging.terminalOut().print(OUT.paint(String.format("%-" + HELP_WIDTH + "s", command), WHITE, true, false));
        AppLogging.terminalOut().println(OUT.plain(explanation));
    }

    static void note(String text) {
        info(text);
    }

    /** Informational text: wizard steps and other non-result lines. */
    static void info(String text) {
        if (text == null) {
            return;
        }
        for (String line : text.split("\n", -1)) {
            AppLogging.terminalOut().println(OUT.plain(line));
        }
    }

    /** Wizard progress. Not a command result, so it stays uncolored. */
    static void ok(String text) {
        info(text);
    }

    /** {@code COMMAND: result} for a completed command. */
    static void okResult(String command, String result) {
        printResult(command, result, GREEN, true);
    }

    /** {@code COMMAND: result} for a failed command. */
    static void errResult(String command, String result) {
        printResult(command, result, RED, true);
    }

    /**
     * Success text with hex lines in cyan so the payload is distinct from the
     * status sentence above it.
     */
    static void okBlock(String text) {
        okBlock(null, text);
    }

    /** First line is {@code COMMAND: result}; later hex lines stay cyan. */
    static void okBlock(String command, String text) {
        if (text == null || text.isBlank()) {
            return;
        }
        String[] lines = text.split("\n", -1);
        boolean first = true;
        for (String line : lines) {
            if (line.isEmpty()) {
                AppLogging.terminalOut().println();
            } else if (isHexLine(line)) {
                data(line);
            } else if (line.toLowerCase(Locale.ROOT).contains("unavailable")) {
                info(line);
            } else if (first && command != null) {
                okResult(command, stripCommandPrefix(command, line));
            } else {
                info(line);
            }
            if (!line.isEmpty()) {
                first = false;
            }
        }
    }

    /** Machine payload (hex). Not a success or a failure by itself. */
    static void data(String text) {
        AppLogging.terminalOut().println(OUT.paint(text, CYAN, false, false));
    }

    static void err(String text) {
        AppLogging.terminalErr().println(ERR.paint(text, RED, true, false));
    }

    /** Caution. Yellow at least; MUST lines use {@link #must}. */
    static void warn(String text) {
        if (text == null) {
            return;
        }
        for (String line : text.split("\n", -1)) {
            AppLogging.terminalOut().println(OUT.paint(line, YELLOW, false, false));
        }
    }

    /** Pairing-key MUST: bold red, same weight as a failure. */
    static void must(String text) {
        AppLogging.terminalErr().println(ERR.paint(text, RED, true, false));
    }

    /**
     * Chip console reply as {@code COMMAND: result}. Failure is red, hex is cyan,
     * other text stays the result body.
     */
    static void reply(String command, String reply) {
        if (reply == null || reply.isBlank()) {
            errResult(command, "(no reply)");
            return;
        }
        String body = reply.strip();
        String first = body.lines().findFirst().orElse("");
        if (isFailure(first)) {
            errResult(command, body);
            return;
        }
        if (isHexBlock(body)) {
            if (body.indexOf('\n') < 0) {
                printResult(command, body, CYAN, false);
            } else {
                AppLogging.terminalOut().println(OUT.paint(label(command) + ":", GREY, true, false));
                data(body);
            }
            return;
        }
        if (body.indexOf('\n') < 0) {
            printResult(command, body, GREY, false);
            return;
        }
        AppLogging.terminalOut().println(OUT.paint(label(command) + ":", GREY, true, false));
        info(body);
    }

    private static void printResult(String command, String result, String resultColor, boolean resultBold) {
        String text = result == null ? "" : result;
        String color = resultColor == null ? GREY : resultColor;
        String head = OUT.paint(label(command), GREY, true, false) + OUT.plain(": ");
        if (text.indexOf('\n') < 0) {
            AppLogging.terminalOut().println(head + OUT.paint(text, color, resultBold, false));
            return;
        }
        String[] lines = text.split("\n", -1);
        AppLogging.terminalOut().println(head + OUT.paint(lines[0], color, resultBold, false));
        for (int i = 1; i < lines.length; i++) {
            AppLogging.terminalOut().println(OUT.paint(lines[i], color, resultBold, false));
        }
    }

    private static String label(String command) {
        if (command == null || command.isBlank()) {
            return "COMMAND";
        }
        return command.strip().replaceAll("\\s+", " ").toUpperCase(Locale.ROOT);
    }

    private static String stripCommandPrefix(String command, String line) {
        String body = line == null ? "" : line.strip();
        String prefix = label(command);
        if (body.regionMatches(true, 0, prefix, 0, prefix.length())) {
            String rest = body.substring(prefix.length()).strip();
            if (rest.startsWith(":")) {
                rest = rest.substring(1).strip();
            }
            return rest.isEmpty() ? body : rest;
        }
        return body;
    }

    static boolean isFailure(String firstLine) {
        if (firstLine == null) {
            return false;
        }
        String lower = firstLine.strip().toLowerCase(Locale.ROOT);
        return lower.equals("failed")
                || lower.startsWith("failed ")
                || lower.startsWith("failed:")
                || lower.startsWith("error");
    }

    static boolean isHexBlock(String reply) {
        boolean any = false;
        for (String line : reply.strip().split("\n", -1)) {
            if (line.isBlank()) {
                continue;
            }
            if (!isHexLine(line)) {
                return false;
            }
            any = true;
        }
        return any;
    }

    static String decorate(String text, String colorCode, boolean bold, boolean dim,
                           boolean colorOn, boolean styleOn) {
        if (text == null || text.isEmpty()) {
            return text == null ? "" : text;
        }
        String open = open(colorCode, bold, dim, colorOn, styleOn);
        if (open.isEmpty()) {
            return text;
        }
        return open + text + RESET;
    }

    private String paint(String text, String colorCode, boolean bold, boolean dim) {
        return decorate(text, colorCode, bold, dim, color, style);
    }

    /** Light grey body text. Typed input stays the terminal default after RESET. */
    String plain(String text) {
        return paint(text, GREY, false, false);
    }

    /**
     * Prompt ask in cyan; {@code (...)} hints in light grey; {@code renew} underlined.
     */
    String paintPrompt(String text) {
        if (text == null || text.isEmpty() || (!color && !style)) {
            return text == null ? "" : text;
        }
        StringBuilder out = new StringBuilder();
        int i = 0;
        while (i < text.length()) {
            if (text.charAt(i) == '(') {
                int end = text.indexOf(')', i);
                if (end < 0) {
                    appendAsk(out, text.substring(i));
                    break;
                }
                appendHint(out, text.substring(i, end + 1));
                i = end + 1;
            } else {
                int next = text.indexOf('(', i);
                if (next < 0) {
                    next = text.length();
                }
                appendAsk(out, text.substring(i, next));
                i = next;
            }
        }
        return out.toString();
    }

    private void appendAsk(StringBuilder out, String text) {
        if (text.isEmpty()) {
            return;
        }
        int from = 0;
        String lower = text.toLowerCase(Locale.ROOT);
        while (from < text.length()) {
            int at = indexOfRenew(lower, from);
            if (at < 0) {
                out.append(paint(text.substring(from), CYAN, false, false));
                return;
            }
            if (at > from) {
                out.append(paint(text.substring(from, at), CYAN, false, false));
            }
            out.append(paintUnderline(text.substring(at, at + 5), CYAN));
            from = at + 5;
        }
    }

    private void appendHint(StringBuilder out, String text) {
        out.append(plain(text));
    }

    private String paintUnderline(String text, String colorCode) {
        if (text == null || text.isEmpty()) {
            return text == null ? "" : text;
        }
        String open = "";
        if (style) {
            open += UNDERLINE;
        }
        if (color && colorCode != null) {
            open += colorCode;
        }
        if (open.isEmpty()) {
            return text;
        }
        return open + text + RESET;
    }

    private static int indexOfRenew(String lower, int from) {
        int at = lower.indexOf("renew", from);
        while (at >= 0) {
            boolean startOk = at == 0 || !Character.isLetterOrDigit(lower.charAt(at - 1));
            int end = at + 5;
            boolean endOk = end == lower.length() || !Character.isLetterOrDigit(lower.charAt(end));
            if (startOk && endOk) {
                return at;
            }
            at = lower.indexOf("renew", at + 1);
        }
        return -1;
    }

    private static String open(String colorCode, boolean bold, boolean dim,
                               boolean colorOn, boolean styleOn) {
        String open = "";
        if (styleOn && bold) {
            open += BOLD;
        }
        if (styleOn && dim) {
            open += DIM;
        }
        if (colorOn && colorCode != null) {
            open += colorCode;
        }
        return open;
    }

    private static boolean isHexLine(String line) {
        String hex = line.strip();
        return hex.length() >= 8 && hex.matches("[0-9a-fA-F]+");
    }

    private static ConsoleStyle detect(FileDescriptor fd, int posixFd) {
        if (forcedOff()) {
            return new ConsoleStyle(false, false);
        }
        String term = System.getenv("TERM");
        boolean dumb = term != null && term.equalsIgnoreCase("dumb");
        boolean forced = forceColor();
        if (forced) {
            return new ConsoleStyle(true, true);
        }
        if (dumb || !isTerminal(fd, posixFd)) {
            return new ConsoleStyle(false, false);
        }
        return new ConsoleStyle(!noColorRequested(), true);
    }

    /** {@code FORCE_COLOR=0} or {@code false} disables color even on a terminal. */
    private static boolean forcedOff() {
        String force = System.getenv("FORCE_COLOR");
        if (force == null) {
            return false;
        }
        String value = force.trim();
        return value.equals("0") || value.equalsIgnoreCase("false");
    }

    private static boolean forceColor() {
        String force = System.getenv("FORCE_COLOR");
        if (force == null) {
            return false;
        }
        String value = force.trim();
        return !value.equals("0") && !value.equalsIgnoreCase("false");
    }

    /** {@code NO_COLOR} and {@code USERAPP_NO_COLOR} disable color when non-empty. */
    private static boolean noColorRequested() {
        return nonEmpty(System.getenv("NO_COLOR")) || nonEmpty(System.getenv("USERAPP_NO_COLOR"));
    }

    private static boolean nonEmpty(String value) {
        return value != null && !value.isEmpty();
    }

    private static boolean isTerminal(FileDescriptor fd, int posixFd) {
        try {
            ProcessBuilder builder = new ProcessBuilder("test", "-t", Integer.toString(posixFd));
            if (fd == FileDescriptor.out) {
                builder.redirectOutput(ProcessBuilder.Redirect.INHERIT);
                builder.redirectError(ProcessBuilder.Redirect.DISCARD);
            } else {
                builder.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                builder.redirectError(ProcessBuilder.Redirect.INHERIT);
            }
            builder.redirectInput(ProcessBuilder.Redirect.DISCARD);
            return builder.start().waitFor() == 0;
        } catch (Exception ignored) {
            return System.console() != null;
        }
    }
}
