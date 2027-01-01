package fel.cvut.hwflow;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Start / stop a child process and its descendants. */
final class Proc implements AutoCloseable {

    final Process process;
    final Path log;

    private Proc(Process process, Path log) {
        this.process = process;
        this.log = log;
    }

    static Proc start(Path cwd, Path log, Map<String, String> extraEnv, String... command)
            throws IOException {
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.directory(cwd.toFile());
        pb.redirectErrorStream(true);
        pb.redirectOutput(log.toFile());
        if (extraEnv != null) {
            pb.environment().putAll(extraEnv);
        }
        dropMissingRuntimeDir(pb);
        return new Proc(pb.start(), log);
    }

    static Proc startPiped(Path cwd, Path log, Map<String, String> extraEnv, String... command)
            throws IOException {
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.directory(cwd.toFile());
        pb.redirectErrorStream(true);
        if (extraEnv != null) {
            pb.environment().putAll(extraEnv);
        }
        dropMissingRuntimeDir(pb);
        Process process = pb.start();
        return new Proc(process, log);
    }

    private static void dropMissingRuntimeDir(ProcessBuilder pb) {
        String runtime = pb.environment().get("XDG_RUNTIME_DIR");
        if (runtime != null && !runtime.isBlank() && !java.nio.file.Files.isDirectory(Path.of(runtime))) {
            pb.environment().remove("XDG_RUNTIME_DIR");
        }
    }

    boolean alive() {
        return process.isAlive();
    }

    @Override
    public void close() {
        destroyTree(process);
    }

    static void destroyTree(Process process) {
        if (process == null) {
            return;
        }
        List<ProcessHandle> descendants = new ArrayList<>();
        process.toHandle().descendants().forEach(descendants::add);
        process.destroy();
        descendants.forEach(ProcessHandle::destroy);
        try {
            process.waitFor(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (process.isAlive()) {
            process.destroyForcibly();
            descendants.forEach(ProcessHandle::destroyForcibly);
        }
    }
}
