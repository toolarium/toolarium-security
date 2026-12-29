/*
 * JavaProcess.java
 *
 * Copyright by toolarium, all rights reserved.
 */
package com.github.toolarium.security.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;


/**
 * Runs a main class in its own JVM, e.g. to test an exit code or security settings which are only read once per JVM.
 *
 * @author patrick
 */
public final class JavaProcess {
    private static final int TIMEOUT_SECONDS = 60;


    /**
     * Constructor for JavaProcess
     */
    private JavaProcess() {
        // NOP
    }


    /**
     * Run a main class with the class path of the test and verify the exit code.
     *
     * @param directory the directory for the temporary files
     * @param securityProperty the security property to set in the JVM, e.g. name=value
     * @param mainClass the main class
     * @param expectedExitCode the expected exit code
     * @return the output
     * @throws Exception in case of error
     */
    public static String run(Path directory, String securityProperty, Class<?> mainClass, int expectedExitCode) throws Exception {
        Path securityFile = Files.write(directory.resolve("java.security"), securityProperty.getBytes(StandardCharsets.ISO_8859_1));
        File outputFile = directory.resolve("output.txt").toFile();
        String java = new File(System.getProperty("java.home"), "bin/java").getPath();
        ProcessBuilder builder = new ProcessBuilder(java, "-Djava.security.properties=" + securityFile, mainClass.getName());
        builder.environment().put("CLASSPATH", System.getProperty("java.class.path"));
        Process process = builder.redirectErrorStream(true).redirectOutput(outputFile).start();
        try {
            assertTrue(process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS), "The process did not end in time!");
        } finally {
            process.destroyForcibly().waitFor();
        }

        String output = new String(Files.readAllBytes(outputFile.toPath()), StandardCharsets.UTF_8);
        assertEquals(expectedExitCode, process.exitValue(), output);
        return output;
    }
}
