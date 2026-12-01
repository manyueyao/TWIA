import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import it.unisa.dia.gas.plaf.jpbc.pairing.a.TypeAPairing;

import java.io.File;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.RandomAccessFile;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

public final class TWIAExperiments {
    private static final int BLOCK_BYTES = 19;
    private static final String PAIRING_PARAMS_FILE = "type-a.properties";
    private static final int DEFAULT_REPEATS = 20;
    private static final int GAMMA = 2;
    private static final byte[] BLOCK_LABEL_DOMAIN = "TWIA/block-label".getBytes(StandardCharsets.US_ASCII);
    private static final String DEFAULT_DATA_DIR = File.separatorChar == '\\'
            ? "F:\\javaproject\\project1\\untitled\\file" : "file";
    private static final DateTimeFormatter WINDOW_FORMAT =
            DateTimeFormatter.ofPattern("yyyyMMddHHmmss");

    private final Path dataDir;
    private final Path tagDir;
    private final int repeats;
    private final boolean smoke;
    private final Pairing pairing;
    private final MessageDigest sha256;
    private final Field<?> zr, g1;
    private final Element g, u, x, y;
    private final Random random = new Random();

    private byte[] windowLabel;

    private TWIAExperiments(Path dataDir, Path tagDir, int repeats, boolean smoke)
            throws NoSuchAlgorithmException {
        this.dataDir = dataDir;
        this.tagDir = tagDir;
        this.repeats = repeats;
        this.smoke = smoke;
        sha256 = MessageDigest.getInstance("SHA-256");
        String parametersPath = pairingParametersPath();
        PairingParameters parameters = PairingFactory.getPairingParameters(parametersPath);
        pairing = new TypeAPairing(parameters);
        zr = pairing.getZr();
        g1 = pairing.getG1();
        BigInteger subgroupOrder = zr.getOrder();
        int subgroupBits = subgroupOrder.bitLength();
        if (subgroupBits <= Byte.SIZE * BLOCK_BYTES) {
            throw new IllegalArgumentException("The subgroup order is too small for "
                    + BLOCK_BYTES + "-byte data blocks.");
        }
        System.out.printf(Locale.ROOT,
                "pairing=TypeA backend=java subgroup_order=%s subgroup_bits=%d"
                        + " base_field_bits=%d params=%s block_bytes=%d%n",
                subgroupOrder, subgroupBits, parameters.getBigInteger("q").bitLength(),
                parametersPath, BLOCK_BYTES);
        g = g1.newRandomElement().getImmutable();
        u = g1.newRandomElement().getImmutable();
        x = nonzeroScalar();
        y = g.powZn(x).getImmutable();
    }

    private static String pairingParametersPath() {
        String configuredPath = System.getProperty("twia.pairing.params");
        if (configuredPath != null) return configuredPath;
        if (Files.isRegularFile(Paths.get(PAIRING_PARAMS_FILE))) return PAIRING_PARAMS_FILE;
        Path sourcePath = Paths.get("src", PAIRING_PARAMS_FILE);
        return Files.isRegularFile(sourcePath) ? sourcePath.toString() : PAIRING_PARAMS_FILE;
    }

    private Element nonzeroScalar() {
        Element value;
        do { value = zr.newRandomElement(); } while (value.isZero());
        return value.getImmutable();
    }

    private void startWindow() {
        String window = LocalDateTime.now().format(WINDOW_FORMAT);
        byte[] bytes = window.getBytes(StandardCharsets.UTF_8);
        windowLabel = ByteBuffer.allocate(4 + bytes.length).putInt(bytes.length).put(bytes).array();
    }

    private static String fileName(int i) {
        return "File_" + i + ".txt";
    }

    private Path tagPath(int i) {
        return tagDir.resolve("tag_" + i + ".bin");
    }

    private Element hashToGroup(byte[] input) {
        sha256.update(BLOCK_LABEL_DOMAIN);
        sha256.update((byte) 0);
        byte[] digest = sha256.digest(input);
        return g1.newElement().setFromHash(digest, 0, digest.length).getImmutable();
    }

    private Element blockHash(int i, int j) {
        byte[] label = ByteBuffer.allocate(windowLabel.length + 8)
                .put(windowLabel).putInt(i).putInt(j).array();
        return hashToGroup(label);
    }

    private Element readBlock(RandomAccessFile input, int j) throws IOException {
        byte[] bytes = new byte[BLOCK_BYTES];
        input.seek((j - 1L) * BLOCK_BYTES);
        input.readFully(bytes);
        return zr.newElement(new BigInteger(1, bytes)).getImmutable();
    }

    private static void writeTags(Path path, TreeMap<Integer, byte[]> tags) throws IOException {
        try (ObjectOutputStream out = new ObjectOutputStream(Files.newOutputStream(path))) {
            out.writeObject(tags);
        }
    }

    @SuppressWarnings("unchecked")
    private static TreeMap<Integer, byte[]> readTags(Path path)
            throws IOException, ClassNotFoundException {
        try (ObjectInputStream in = new ObjectInputStream(Files.newInputStream(path))) {
            return (TreeMap<Integer, byte[]>) in.readObject();
        }
    }

    private void tagGen(int n, int s) throws IOException {
        startWindow();
        for (int i = 1; i <= n; i++) {
            TreeMap<Integer, byte[]> tags = new TreeMap<>();
            try (RandomAccessFile input = new RandomAccessFile(dataDir.resolve(fileName(i)).toFile(), "r")) {
                for (int j = 1; j <= s; j++) {
                    Element m = readBlock(input, j);
                    Element sigma = blockHash(i, j).mul(u.powZn(m)).powZn(x);
                    tags.put(j, sigma.toBytes());
                }
            }
            writeTags(tagPath(i), tags);
        }
    }

    private TreeMap<Integer, Element> challenge(int s, int c) {
        if (c < 1 || c > s) throw new IllegalArgumentException("Require 1 <= c <= s");
        TreeSet<Integer> positions = new TreeSet<>();
        while (positions.size() < c) positions.add(1 + random.nextInt(s));
        TreeMap<Integer, Element> result = new TreeMap<>();
        for (int j : positions) result.put(j, nonzeroScalar());
        return result;
    }

    private static final class Proof {
        private final Element[] tags, data;

        private Proof(int gamma) {
            tags = new Element[gamma];
            data = new Element[gamma];
        }
    }

    private static int boundary(int k, int activeCount, int gamma) {
        return (int) ((long) k * activeCount / gamma);
    }

    private static final class ProofInputs {
        private final Element[][] blocks, tags;
        private final Element[] coefficients;

        private ProofInputs(Element[][] blocks, Element[][] tags, Element[] coefficients) {
            this.blocks = blocks;
            this.tags = tags;
            this.coefficients = coefficients;
        }
    }

    private ProofInputs prepareProofInputs(List<Integer> active, TreeMap<Integer, Element> challenge)
            throws IOException, ClassNotFoundException {
        int[] positions = challenge.keySet().stream().mapToInt(Integer::intValue).toArray();
        Element[] coefficients = challenge.values().toArray(new Element[positions.length]);
        Element[][] blocks = new Element[active.size()][positions.length];
        Element[][] tags = new Element[active.size()][positions.length];
        for (int p = 0; p < active.size(); p++) {
            int i = active.get(p);
            TreeMap<Integer, byte[]> serializedTags = readTags(tagPath(i));
            try (RandomAccessFile input = new RandomAccessFile(dataDir.resolve(fileName(i)).toFile(), "r")) {
                for (int l = 0; l < positions.length; l++) {
                    int j = positions[l];
                    byte[] encoded = serializedTags.get(j);
                    if (encoded == null) throw new IOException("Missing tag: file " + i + ", block " + j);
                    tags[p][l] = g1.newElementFromBytes(encoded).getImmutable();
                    blocks[p][l] = readBlock(input, j);
                }
            }
        }
        return new ProofInputs(blocks, tags, coefficients);
    }

    private Proof proofGen(ProofInputs inputs, int gamma) {
        int fileCount = inputs.blocks.length;
        int challengedBlocks = inputs.coefficients.length;
        if (gamma < 1 || gamma > fileCount) throw new IllegalArgumentException("Invalid gamma");
        if (challengedBlocks == 0) throw new IllegalArgumentException("Empty challenge");
        Proof proof = new Proof(gamma);
        for (int k = 0; k < gamma; k++) {
            Element[] byPosition = new Element[challengedBlocks];
            Element mu = null;
            int start = boundary(k, fileCount, gamma);
            int end = boundary(k + 1, fileCount, gamma);
            for (int p = start; p < end; p++) {
                for (int l = 0; l < challengedBlocks; l++) {
                    Element sigma = inputs.tags[p][l];
                    byPosition[l] = p == start ? sigma.duplicate() : byPosition[l].mul(sigma);
                    Element weightedBlock = inputs.blocks[p][l].duplicate().mul(inputs.coefficients[l]);
                    mu = mu == null ? weightedBlock : mu.add(weightedBlock);
                }
            }

            Element groupTag = null;
            for (int l = 0; l < challengedBlocks; l++) {
                Element term = byPosition[l].powZn(inputs.coefficients[l]);
                groupTag = groupTag == null ? term : groupTag.mul(term);
            }
            proof.tags[k] = groupTag.getImmutable();
            proof.data[k] = mu.getImmutable();
        }
        return proof;
    }

    private boolean proofVerify(List<Integer> active, TreeMap<Integer, Element> challenge, int gamma, Proof proof) {
        if (gamma < 1 || gamma > active.size() || challenge.isEmpty()
                || proof.tags.length != gamma || proof.data.length != gamma) {
            return false;
        }

        Element[] groupHashes = new Element[gamma];
        for (int k = 0; k < gamma; k++) {
            if (proof.tags[k] == null || proof.data[k] == null) return false;
            int start = boundary(k, active.size(), gamma);
            int end = boundary(k + 1, active.size(), gamma);
            Element r = null;
            for (Map.Entry<Integer, Element> entry : challenge.entrySet()) {
                int j = entry.getKey();
                Element hashes = blockHash(active.get(start), j).duplicate();
                for (int p = start + 1; p < end; p++) {
                    hashes = hashes.mul(blockHash(active.get(p), j));
                }
                Element term = hashes.powZn(entry.getValue());
                r = r == null ? term : r.mul(term);
            }
            groupHashes[k] = r;
        }

        Element tStar = null, rStar = null, muStar = null;
        for (int k = 0; k < gamma; k++) {
            Element eta = nonzeroScalar();
            Element weightedTag = proof.tags[k].duplicate().powZn(eta);
            Element weightedHash = groupHashes[k].powZn(eta);
            Element weightedData = proof.data[k].duplicate().mul(eta);
            if (k == 0) {
                tStar = weightedTag;
                rStar = weightedHash;
                muStar = weightedData;
            } else {
                tStar = tStar.mul(weightedTag);
                rStar = rStar.mul(weightedHash);
                muStar = muStar.add(weightedData);
            }
        }
        Element left = pairing.pairing(tStar, g);
        Element right = pairing.pairing(rStar.mul(u.powZn(muStar)), y);
        return left.equals(right);
    }

    private static List<Integer> firstFiles(int n) {
        List<Integer> files = new ArrayList<>(n);
        for (int i = 1; i <= n; i++) files.add(i);
        return files;
    }

    private double meanMs(long nanos) {
        return nanos / (repeats * 1_000_000.0);
    }

    private void tagProofPoint(String axis, int n, int s) throws Exception {
        List<Integer> active = firstFiles(n);
        long tagNanos = 0, proofNanos = 0;
        for (int trial = 1; trial <= repeats; trial++) {
            long start = System.nanoTime();
            tagGen(n, s);
            tagNanos += System.nanoTime() - start;
            TreeMap<Integer, Element> chal = challenge(s, s);
            ProofInputs inputs = prepareProofInputs(active, chal);
            start = System.nanoTime();
            Proof proof = proofGen(inputs, GAMMA);
            proofNanos += System.nanoTime() - start;
            requireValid(proofVerify(active, chal, GAMMA, proof), "tag-proof-" + axis, n, s, GAMMA, trial);
        }
        System.out.printf(Locale.ROOT,
                "[tag-proof-%s] n=%d s=%d c=%d gamma=%d taggen_ms=%.3f proofgen_ms=%.3f ok=%d/%d%n",
                axis, n, s, s, GAMMA, meanMs(tagNanos), meanMs(proofNanos), repeats, repeats);
    }

    private void runTagProof() throws Exception {
        for (int s : blockSweep()) tagProofPoint("blocks", fixedFiles(), s);
        for (int n : fileSweep()) tagProofPoint("files", n, fixedBlocks());
    }

    private static void requireValid(boolean ok, String study, int n, int c, int gamma, int trial) {
        if (!ok) {
            throw new IllegalStateException(study + ": failed n=" + n + ", c=" + c
                    + ", gamma=" + gamma + ", trial=" + trial);
        }
    }

    private void timeAudit(String study, List<Integer> active, TreeMap<Integer, Element> chal,
                           int gamma, int trial, long[] nanos) throws IOException, ClassNotFoundException {
        ProofInputs inputs = prepareProofInputs(active, chal);
        long start = System.nanoTime();
        Proof proof = proofGen(inputs, gamma);
        long beforeVerify = System.nanoTime();
        boolean valid = proofVerify(active, chal, gamma, proof);
        long end = System.nanoTime();
        requireValid(valid, study, active.size(), chal.size(), gamma, trial);
        nanos[0] += beforeVerify - start;
        nanos[1] += end - beforeVerify;
    }

    private void printAudit(String study, int deleted, int n, int s, int c, int gamma, long[] nanos) {
        System.out.printf(Locale.ROOT,
                "[%s] deleted=%d n=%d s=%d c=%d gamma=%d proofgen_ms=%.3f proofverify_ms=%.3f ok=%d/%d%n",
                study, deleted, n, s, c, gamma, meanMs(nanos[0]), meanMs(nanos[1]), repeats, repeats);
    }

    private void auditPoint(String study, int deleted, List<Integer> active, int s, int c)
            throws Exception {
        long[] nanos = new long[2];
        for (int trial = 1; trial <= repeats; trial++) {
            TreeMap<Integer, Element> chal = challenge(s, c);
            timeAudit(study, active, chal, GAMMA, trial, nanos);
        }
        printAudit(study, deleted, active.size(), s, c, GAMMA, nanos);
    }

    private void runVerify() throws Exception {
        tagGen(maxFiles(), maxBlocks());
        for (int c : blockSweep()) auditPoint("verify-blocks", 0, firstFiles(fixedFiles()), maxBlocks(), c);
        for (int n : fileSweep()) auditPoint("verify-files", 0, firstFiles(n), maxBlocks(), fixedBlocks());
    }

    private void runGamma() throws Exception {
        int n = fixedFiles(), s = fixedBlocks();
        int[] groups = smoke ? new int[]{2, 3, 4} : new int[]{2, 5, 10, 25, 50};
        tagGen(n, s);
        List<Integer> active = firstFiles(n);
        long[][] totals = new long[groups.length][2];
        for (int trial = 1; trial <= repeats; trial++) {
            TreeMap<Integer, Element> chal = challenge(s, s);
            for (int k = 0; k < groups.length; k++) {
                timeAudit("gamma", active, chal, groups[k], trial, totals[k]);
            }
        }
        for (int k = 0; k < groups.length; k++) {
            printAudit("gamma", 0, n, s, s, groups[k], totals[k]);
        }
    }

    private void runPostDelete() throws Exception {
        int n = fixedFiles(), s = fixedBlocks();
        int[] counts = smoke ? new int[]{0, 1, 2} : new int[]{0, 5, 10, 15, 20, 25};
        tagGen(n, s);
        List<Integer> active = firstFiles(n);
        int deleted = 0;
        for (int count : counts) {
            while (deleted < count) {
                Integer i = 2 * (++deleted);
                if (!active.remove(i)) {
                    throw new IllegalStateException("Cannot delete inactive file " + i);
                }
            }
            auditPoint("post-delete", deleted, active, s, s);
        }
    }

    private int[] fileSweep() { return smoke ? new int[]{2, 4} : new int[]{20, 40, 60, 80, 100}; }
    private int[] blockSweep() { return smoke ? new int[]{2, 4} : new int[]{200, 400, 600, 800, 1000}; }
    private int fixedFiles() { return smoke ? 4 : 50; }
    private int fixedBlocks() { return smoke ? 2 : 500; }
    private int maxFiles() { return smoke ? 4 : 100; }
    private int maxBlocks() { return smoke ? 4 : 1000; }

    private static void validateData(Path dir, int n, int s) throws IOException {
        long minBytes = (long) s * BLOCK_BYTES;
        for (int i = 1; i <= n; i++) {
            Path file = dir.resolve(fileName(i));
            if (!Files.isRegularFile(file) || Files.size(file) < minBytes) {
                throw new IOException("Expected " + file + " with at least " + minBytes
                        + " bytes for " + s + " blocks of " + BLOCK_BYTES + " bytes.");
            }
        }
    }

    private static void writeSmokeData(Path dir) throws IOException {
        Random seeded = new Random(1);
        byte[] bytes = new byte[4 * BLOCK_BYTES];
        for (int i = 1; i <= 4; i++) {
            seeded.nextBytes(bytes);
            Files.write(dir.resolve(fileName(i)), bytes);
        }
    }

    private static void removeTempTree(Path root) throws IOException {
        try (Stream<Path> paths = Files.walk(root)) {
            Iterator<Path> descending = paths.sorted(Comparator.reverseOrder()).iterator();
            while (descending.hasNext()) Files.deleteIfExists(descending.next());
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "--help".equals(args[0])) {
            System.out.printf("Usage: TWIAExperiments <tag-proof|verify|gamma|post-delete|all>"
                    + " [data-dir=%s] [repeats=%d]%n", DEFAULT_DATA_DIR, DEFAULT_REPEATS);
            System.out.println("       TWIAExperiments (defaults to all)");
            System.out.println("       TWIAExperiments smoke");
            System.out.println("Pairing parameters: type-a.properties, src/type-a.properties,"
                    + " or -Dtwia.pairing.params=<path>.");
            return;
        }
        String mode = args.length == 0 ? "all" : args[0];
        boolean smoke = mode.equals("smoke");
        boolean all = smoke || mode.equals("all");
        if (args.length > 3 || (smoke && args.length != 1)
                || (!all && !mode.matches("tag-proof|verify|gamma|post-delete"))) {
            throw new IllegalArgumentException("Invalid arguments; see --help.");
        }
        int repeats = args.length == 3 ? Integer.parseInt(args[2]) : DEFAULT_REPEATS;
        if (repeats < 1) throw new IllegalArgumentException("repeats must be positive");

        Path temp = Files.createTempDirectory("twia-experiments-");
        try {
            Path data = smoke ? Files.createDirectory(temp.resolve("data"))
                    : Paths.get(args.length >= 2 ? args[1] : DEFAULT_DATA_DIR).toAbsolutePath();
            Path tags = Files.createDirectory(temp.resolve("tags"));
            if (smoke) writeSmokeData(data);
            if (smoke) {
                validateData(data, 4, 4);
            } else if (mode.equals("tag-proof")) {
                validateData(data, 50, 1000);
                validateData(data, 100, 500);
            } else if (mode.equals("gamma") || mode.equals("post-delete")) {
                validateData(data, 50, 500);
            } else {
                validateData(data, 100, 1000);
            }

            System.out.printf(Locale.ROOT, "TWIA mode=%s repeats=%d data=%s%n", mode, repeats, data);
            TWIAExperiments test = new TWIAExperiments(data, tags, repeats, smoke);
            if (all || mode.equals("tag-proof")) test.runTagProof();
            if (all || mode.equals("verify")) test.runVerify();
            if (all || mode.equals("gamma")) test.runGamma();
            if (all || mode.equals("post-delete")) test.runPostDelete();
        } finally {
            removeTempTree(temp);
        }
    }
}
