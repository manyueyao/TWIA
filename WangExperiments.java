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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

public final class WangExperiments {
    private static final int BLOCK_BYTES = 19;
    private static final String PAIRING_PARAMS_FILE = "type-a.properties";
    private static final int DEFAULT_REPEATS = 20;
    private static final String DEFAULT_DATA_DIR = File.separatorChar == '\\'
            ? "F:\\javaproject\\project1\\untitled\\file" : "file";
    private static final byte[] ID = "WangHaiJu".getBytes(StandardCharsets.UTF_8);
    private static final byte[] IDENTITY_DOMAIN = "Wang/identity".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] FILE_LABEL_DOMAIN = "Wang/file-label".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] WINDOW_LABEL_DOMAIN = "Wang/window-label".getBytes(StandardCharsets.US_ASCII);
    private static final DateTimeFormatter WINDOW_FORMAT =
            DateTimeFormatter.ofPattern("yyyyMMddHHmmss");

    private final Path dataDir;
    private final Path tagDir;
    private final int repeats;
    private final boolean smoke;
    private final Pairing pairing;
    private final MessageDigest sha256;
    private final Field<?> zr, g1;
    private final Element g, u, y, rPublic, signingKey;
    private final Random random = new Random();
    private String window;

    private WangExperiments(Path dataDir, Path tagDir, int repeats, boolean smoke)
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
        Element x = nonzeroScalar();
        y = g.powZn(x).getImmutable();
        Element r = nonzeroScalar();
        rPublic = g.powZn(r).getImmutable();
        signingKey = r.add(x.mul(identityHash())).getImmutable();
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

    private Element identityHash() {
        byte[] keyBytes = rPublic.toBytes();
        byte[] input = Arrays.copyOf(ID, ID.length + keyBytes.length);
        System.arraycopy(keyBytes, 0, input, ID.length, keyBytes.length);
        byte[] digest = digest(IDENTITY_DOMAIN, input);
        BigInteger nonzeroRange = zr.getOrder().subtract(BigInteger.ONE);
        BigInteger scalar = new BigInteger(1, digest).mod(nonzeroRange).add(BigInteger.ONE);
        return zr.newElement(scalar).getImmutable();
    }

    private byte[] digest(byte[] domain, byte[] input) {
        sha256.update(domain);
        sha256.update((byte) 0);
        return sha256.digest(input);
    }

    private Element hashToGroup(byte[] domain, String label) {
        byte[] digest = digest(domain, label.getBytes(StandardCharsets.UTF_8));
        return g1.newElement().setFromHash(digest, 0, digest.length).getImmutable();
    }

    private static String fileName(int i) {
        return "File_" + i + ".txt";
    }

    private Path tagPath(int i) {
        return tagDir.resolve("tag_" + i + ".bin");
    }

    private Path auxPath(int n) {
        return tagDir.resolve("aux_" + n + ".bin");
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

    private void tagGen(int n, int s, Set<Integer> snapshots) throws IOException {
        window = LocalDateTime.now().format(WINDOW_FORMAT);
        for (int i = 1; i <= n; i++) {
            String name = fileName(i);
            TreeMap<Integer, byte[]> tags = new TreeMap<>();
            try (RandomAccessFile input = new RandomAccessFile(dataDir.resolve(name).toFile(), "r")) {
                for (int j = 1; j <= s; j++) {
                    Element m = readBlock(input, j);
                    Element h = hashToGroup(FILE_LABEL_DOMAIN, window + name + j);
                    Element sigma = h.mul(u.powZn(m)).powZn(signingKey);
                    tags.put(j, sigma.toBytes());
                }
            }
            writeTags(tagPath(i), tags);
        }

        writeAuxiliaryTags(n, s, snapshots);
    }

    private void writeAuxiliaryTags(int n, int s, Set<Integer> snapshots) throws IOException {
        Element[] inverseProducts = new Element[s + 1];
        for (int j = 1; j <= s; j++) inverseProducts[j] = g1.newOneElement();

        for (int i = 1; i <= n; i++) {
            String name = fileName(i);
            for (int j = 1; j <= s; j++) {
                Element h = hashToGroup(FILE_LABEL_DOMAIN, window + name + j);
                inverseProducts[j] = inverseProducts[j].mul(h.invert());
            }
            if (snapshots.contains(i)) {
                TreeMap<Integer, byte[]> auxiliary = new TreeMap<>();
                for (int j = 1; j <= s; j++) {
                    Element h = hashToGroup(WINDOW_LABEL_DOMAIN, window + j);
                    Element omega = inverseProducts[j].duplicate().mul(h).powZn(signingKey);
                    auxiliary.put(j, omega.toBytes());
                }
                writeTags(auxPath(i), auxiliary);
            }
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
        private final Element tag, data;

        private Proof(Element tag, Element data) {
            this.tag = tag;
            this.data = data;
        }
    }

    private static final class ProofInputs {
        private final Element[][] blocks, tags;
        private final Element[] coefficients, auxiliaryTags;

        private ProofInputs(Element[][] blocks, Element[][] tags, Element[] coefficients,
                            Element[] auxiliaryTags) {
            this.blocks = blocks;
            this.tags = tags;
            this.coefficients = coefficients;
            this.auxiliaryTags = auxiliaryTags;
        }
    }

    private Element[] readChallengedTags(Path path, int[] positions)
            throws IOException, ClassNotFoundException {
        TreeMap<Integer, byte[]> serializedTags = readTags(path);
        Element[] tags = new Element[positions.length];
        for (int l = 0; l < positions.length; l++) {
            int j = positions[l];
            byte[] encoded = serializedTags.get(j);
            if (encoded == null) throw new IOException("Missing tag in " + path + " for block " + j);
            tags[l] = g1.newElementFromBytes(encoded).getImmutable();
        }
        return tags;
    }

    private ProofInputs prepareProofInputs(int n, TreeMap<Integer, Element> challenge)
            throws IOException, ClassNotFoundException {
        int[] positions = challenge.keySet().stream().mapToInt(Integer::intValue).toArray();
        Element[] coefficients = challenge.values().toArray(new Element[positions.length]);
        Element[][] blocks = new Element[n][positions.length];
        Element[][] tags = new Element[n][];
        for (int i = 1; i <= n; i++) {
            tags[i - 1] = readChallengedTags(tagPath(i), positions);
            try (RandomAccessFile input = new RandomAccessFile(dataDir.resolve(fileName(i)).toFile(), "r")) {
                for (int l = 0; l < positions.length; l++) {
                    blocks[i - 1][l] = readBlock(input, positions[l]);
                }
            }
        }
        Element[] auxiliaryTags = readChallengedTags(auxPath(n), positions);
        return new ProofInputs(blocks, tags, coefficients, auxiliaryTags);
    }

    private Proof proofGen(ProofInputs inputs) {
        int challengedBlocks = inputs.coefficients.length;
        Element mu = zr.newZeroElement().getImmutable();
        Element[] byPosition = new Element[challengedBlocks];
        for (int l = 0; l < challengedBlocks; l++) {
            byPosition[l] = g1.newOneElement().getImmutable();
        }

        for (int p = 0; p < inputs.blocks.length; p++) {
            Element fileSum = zr.newZeroElement().getImmutable();
            for (int l = 0; l < challengedBlocks; l++) {
                byPosition[l] = byPosition[l].mul(inputs.tags[p][l]).getImmutable();
                Element weightedBlock = inputs.blocks[p][l].mul(inputs.coefficients[l]);
                fileSum = fileSum.add(weightedBlock).getImmutable();
            }
            mu = mu.add(fileSum).getImmutable();
        }

        Element tag = g1.newOneElement().getImmutable();
        for (int l = 0; l < challengedBlocks; l++) {
            Element term = byPosition[l].mul(inputs.auxiliaryTags[l])
                    .powZn(inputs.coefficients[l]).getImmutable();
            tag = tag.mul(term).getImmutable();
        }
        return new Proof(tag, mu);
    }

    private boolean proofVerify(TreeMap<Integer, Element> challenge, Proof proof) {
        Element left = pairing.pairing(proof.tag, g);
        Element rhs = g1.newOneElement().getImmutable();
        for (Map.Entry<Integer, Element> entry : challenge.entrySet()) {
            Element term = hashToGroup(WINDOW_LABEL_DOMAIN, window + entry.getKey()).powZn(entry.getValue());
            rhs = rhs.mul(term).getImmutable();
        }
        rhs = rhs.mul(u.powZn(proof.data)).getImmutable();
        Element userKey = y.powZn(identityHash()).mul(rPublic);
        Element right = pairing.pairing(rhs, userKey);
        return left.equals(right);
    }

    private double meanMs(long nanos) {
        return nanos / (repeats * 1_000_000.0);
    }

    private static void requireValid(boolean ok, String study, int n, int c, int trial) {
        if (!ok) {
            throw new IllegalStateException(study + ": failed n=" + n + ", c=" + c + ", trial=" + trial);
        }
    }

    private void tagProofPoint(String axis, int n, int s) throws Exception {
        long tagNanos = 0, proofNanos = 0;
        Set<Integer> snapshot = Collections.singleton(n);
        for (int trial = 1; trial <= repeats; trial++) {
            long start = System.nanoTime();
            tagGen(n, s, snapshot);
            tagNanos += System.nanoTime() - start;
            TreeMap<Integer, Element> chal = challenge(s, s);
            ProofInputs inputs = prepareProofInputs(n, chal);
            start = System.nanoTime();
            Proof proof = proofGen(inputs);
            proofNanos += System.nanoTime() - start;
            requireValid(proofVerify(chal, proof), "tag-proof-" + axis, n, s, trial);
        }
        System.out.printf(Locale.ROOT,
                "[tag-proof-%s] n=%d s=%d c=%d taggen_ms=%.3f proofgen_ms=%.3f ok=%d/%d%n",
                axis, n, s, s, meanMs(tagNanos), meanMs(proofNanos), repeats, repeats);
    }

    private void runTagProof() throws Exception {
        for (int s : blockSweep()) tagProofPoint("blocks", fixedFiles(), s);
        for (int n : fileSweep()) tagProofPoint("files", n, fixedBlocks());
    }

    private void verifyPoint(String axis, int n, int s, int c) throws Exception {
        long verifyNanos = 0;
        for (int trial = 1; trial <= repeats; trial++) {
            TreeMap<Integer, Element> chal = challenge(s, c);
            ProofInputs inputs = prepareProofInputs(n, chal);
            Proof proof = proofGen(inputs);
            long start = System.nanoTime();
            boolean ok = proofVerify(chal, proof);
            verifyNanos += System.nanoTime() - start;
            requireValid(ok, "verify-" + axis, n, c, trial);
        }
        System.out.printf(Locale.ROOT, "[verify-%s] n=%d s=%d c=%d proofverify_ms=%.3f ok=%d/%d%n",
                axis, n, s, c, meanMs(verifyNanos), repeats, repeats);
    }

    private void runVerify() throws Exception {
        Set<Integer> snapshots = new TreeSet<>();
        snapshots.add(fixedFiles());
        for (int n : fileSweep()) snapshots.add(n);
        tagGen(maxFiles(), maxBlocks(), snapshots);
        for (int c : blockSweep()) verifyPoint("blocks", fixedFiles(), maxBlocks(), c);
        for (int n : fileSweep()) verifyPoint("files", n, maxBlocks(), fixedBlocks());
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
            System.out.printf("Usage: WangExperiments <tag-proof|verify|all>"
                    + " [data-dir=%s] [repeats=%d]%n", DEFAULT_DATA_DIR, DEFAULT_REPEATS);
            System.out.println("       WangExperiments (defaults to all)");
            System.out.println("       WangExperiments smoke");
            System.out.println("Pairing parameters: type-a.properties, src/type-a.properties,"
                    + " or -Dtwia.pairing.params=<path>.");
            return;
        }
        String mode = args.length == 0 ? "all" : args[0];
        boolean smoke = mode.equals("smoke");
        boolean all = smoke || mode.equals("all");
        if (args.length > 3 || (smoke && args.length != 1)
                || (!all && !mode.matches("tag-proof|verify"))) {
            throw new IllegalArgumentException("Invalid arguments; see --help.");
        }
        int repeats = args.length == 3 ? Integer.parseInt(args[2]) : DEFAULT_REPEATS;
        if (repeats < 1) throw new IllegalArgumentException("repeats must be positive");

        Path temp = Files.createTempDirectory("wang-experiments-");
        try {
            Path data = smoke ? Files.createDirectory(temp.resolve("data"))
                    : Paths.get(args.length >= 2 ? args[1] : DEFAULT_DATA_DIR).toAbsolutePath();
            Path tags = Files.createDirectory(temp.resolve("tags"));
            if (smoke) writeSmokeData(data);
            if (mode.equals("tag-proof")) {
                validateData(data, 50, 1000);
                validateData(data, 100, 500);
            } else {
                validateData(data, smoke ? 4 : 100, smoke ? 4 : 1000);
            }

            System.out.printf(Locale.ROOT, "Wang mode=%s repeats=%d data=%s%n", mode, repeats, data);
            WangExperiments test = new WangExperiments(data, tags, repeats, smoke);
            if (all || mode.equals("tag-proof")) test.runTagProof();
            if (all || mode.equals("verify")) test.runVerify();
        } finally {
            removeTempTree(temp);
        }
    }
}
