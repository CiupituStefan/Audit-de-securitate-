package eu.cyberaudit.validator;

import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.tsl.LOTLInfo;
import eu.europa.esig.dss.model.tsl.TLInfo;
import eu.europa.esig.dss.model.tsl.TLValidationJobSummary;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.service.crl.OnlineCRLSource;
import eu.europa.esig.dss.service.http.commons.CommonsDataLoader;
import eu.europa.esig.dss.service.http.commons.FileCacheDataLoader;
import eu.europa.esig.dss.service.http.commons.OCSPDataLoader;
import eu.europa.esig.dss.service.http.proxy.ProxyConfig;
import eu.europa.esig.dss.service.http.proxy.ProxyProperties;
import eu.europa.esig.dss.service.ocsp.OnlineOCSPSource;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.client.http.IgnoreDataLoader;
import eu.europa.esig.dss.spi.tsl.TrustedListsCertificateSource;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.aia.DefaultAIASource;
import eu.europa.esig.dss.tsl.function.OfficialJournalSchemeInformationURI;
import eu.europa.esig.dss.tsl.function.TLPredicateFactory;
import eu.europa.esig.dss.tsl.job.TLValidationJob;
import eu.europa.esig.dss.tsl.source.LOTLSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Independent validation of a signed PDF with the EU DSS library and the EU trusted
 * lists, for CYBERAUDIT PRO (Sprint 06.2).
 *
 * <p>Trust: the List of Trusted Lists is accepted only if signed by one of the
 * certificates published in the Official Journal (directory given with --oj-certs,
 * the same pinned set as the API) and announced by the OJ publication given with
 * --oj-url; national lists are accepted only if signed by a certificate the LOTL
 * announces. Validation follows the default DSS validation policy (ETSI EN 319 102-1
 * and the qualification rules of ETSI TS 119 615 / 119 172-4).
 *
 * <p>Output: one JSON object on stdout; the full ETSI validation report, the DSS
 * detailed report and the diagnostic data are written to --reports-dir.
 */
public final class Main {

    static final String VERSION = "1.0.0";
    static final String DSS_VERSION = "6.5.1";

    private Main() {
    }

    public static void main(String[] args) {
        Map<String, String> opts = new LinkedHashMap<>();
        for (int i = 0; i + 1 < args.length; i += 2) {
            if (!args[i].startsWith("--")) {
                fail("usage", "unexpected argument " + args[i]);
            }
            opts.put(args[i].substring(2), args[i + 1]);
        }
        String document = opts.get("document");
        String cache = opts.get("cache");
        String ojCerts = opts.get("oj-certs");
        String ojUrl = opts.get("oj-url");
        if (document == null || cache == null || ojCerts == null || ojUrl == null) {
            fail("usage", "--document --cache --oj-certs --oj-url are required");
        }
        String lotlUrl = opts.getOrDefault("lotl-url", "https://ec.europa.eu/tools/lotl/eu-lotl.xml");
        String refresh = opts.getOrDefault("refresh", "online");
        String territories = opts.getOrDefault("territories", "");
        String reportsDir = opts.get("reports-dir");
        try {
            run(document, cache, ojCerts, ojUrl, lotlUrl, refresh, territories, reportsDir,
                opts.get("validation-time"));
        } catch (Throwable e) {
            fail("error", e.getClass().getSimpleName() + ": " + String.valueOf(e.getMessage()));
        }
    }

    static void run(String document, String cache, String ojCerts, String ojUrl, String lotlUrl,
                    String refresh, String territories, String reportsDir, String validationTime)
            throws Exception {
        CommonTrustedCertificateSource ojSource = new CommonTrustedCertificateSource();
        List<String> ojDigests = new ArrayList<>();
        File[] files = new File(ojCerts).listFiles((d, n) -> n.endsWith(".der"));
        if (files == null || files.length == 0) {
            fail("usage", "no .der certificates in --oj-certs");
        }
        for (File f : files) {
            byte[] der = Files.readAllBytes(f.toPath());
            ojSource.addCertificate(DSSUtils.loadCertificate(der));
            ojDigests.add(sha256(der));
        }

        LOTLSource lotl = new LOTLSource();
        lotl.setUrl(lotlUrl);
        lotl.setCertificateSource(ojSource);
        lotl.setSigningCertificatesAnnouncementPredicate(new OfficialJournalSchemeInformationURI(ojUrl));
        lotl.setPivotSupport(true);
        if (!territories.isBlank()) {
            lotl.setTlPredicate(TLPredicateFactory.createEUTLCountryCodePredicate(
                territories.toUpperCase().split(",")));
        }

        CommonsDataLoader http = new CommonsDataLoader();
        ProxyConfig proxy = proxyFromSystem();
        if (proxy != null) {
            http.setProxyConfig(proxy);
        }
        FileCacheDataLoader online = new FileCacheDataLoader(http);
        online.setCacheExpirationTime(0);
        online.setFileCacheDirectory(new File(cache));
        FileCacheDataLoader offline = new FileCacheDataLoader();
        offline.setDataLoader(new IgnoreDataLoader());
        offline.setCacheExpirationTime(-1);
        offline.setFileCacheDirectory(new File(cache));

        TrustedListsCertificateSource tlSource = new TrustedListsCertificateSource();
        TLValidationJob job = new TLValidationJob();
        job.setListOfTrustedListSources(lotl);
        job.setTrustedListCertificateSource(tlSource);
        job.setOnlineDataLoader(online);
        job.setOfflineDataLoader(offline);
        if ("offline".equals(refresh)) {
            job.offlineRefresh();
        } else {
            job.onlineRefresh();
        }

        CommonCertificateVerifier verifier = new CommonCertificateVerifier();
        verifier.setTrustedCertSources(tlSource);
        verifier.setCrlSource(new OnlineCRLSource(http));
        OCSPDataLoader ocspHttp = new OCSPDataLoader();
        if (proxy != null) {
            ocspHttp.setProxyConfig(proxy);
        }
        verifier.setOcspSource(new OnlineOCSPSource(ocspHttp));
        verifier.setAIASource(new DefaultAIASource(http));

        byte[] docBytes = Files.readAllBytes(Path.of(document));
        SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new FileDocument(document));
        validator.setCertificateVerifier(verifier);
        if (validationTime != null) {
            validator.setValidationTime(Date.from(Instant.parse(validationTime)));
        }
        Reports reports = validator.validateDocument();
        SimpleReport simple = reports.getSimpleReport();

        StringBuilder out = new StringBuilder();
        out.append('{');
        field(out, "validator", "cyberaudit-validator/" + VERSION).append(',');
        field(out, "library", "eu.europa.ec.joinup.sd-dss " + DSS_VERSION).append(',');
        field(out, "policy", "DSS default validation policy (ETSI EN 319 102-1)").append(',');
        field(out, "validation_time", simple.getValidationTime().toInstant().toString()).append(',');
        field(out, "document_sha256", sha256(docBytes)).append(',');
        out.append("\"signatures_count\":").append(simple.getSignaturesCount()).append(',');
        out.append("\"signatures\":[");
        boolean first = true;
        for (String id : simple.getSignatureIdList()) {
            if (!first) {
                out.append(',');
            }
            first = false;
            out.append('{');
            field(out, "id", id).append(',');
            field(out, "indication", str(simple.getIndication(id))).append(',');
            field(out, "subindication", str(simple.getSubIndication(id))).append(',');
            field(out, "qualification", str(simple.getSignatureQualification(id))).append(',');
            field(out, "format", str(simple.getSignatureFormat(id))).append(',');
            field(out, "signed_by", simple.getSignedBy(id)).append(',');
            field(out, "signing_time", date(simple.getSigningTime(id))).append(',');
            field(out, "best_signature_time", date(simple.getBestSignatureTime(id))).append(',');
            list(out, "ades_errors", messages(simple.getAdESValidationErrors(id))).append(',');
            list(out, "ades_warnings", messages(simple.getAdESValidationWarnings(id))).append(',');
            list(out, "qualification_errors", messages(simple.getQualificationErrors(id))).append(',');
            list(out, "qualification_warnings", messages(simple.getQualificationWarnings(id)));
            out.append('}');
        }
        out.append("],");
        out.append("\"trusted_lists\":{");
        field(out, "lotl_url", lotlUrl).append(',');
        field(out, "oj_url", ojUrl).append(',');
        list(out, "oj_certificates_sha256", ojDigests).append(',');
        field(out, "refresh", refresh).append(',');
        out.append("\"sources\":[");
        TLValidationJobSummary summary = job.getSummary();
        first = true;
        for (LOTLInfo info : summary.getLOTLInfos()) {
            first = tlInfo(out, info, first);
            for (TLInfo tl : info.getTLInfos()) {
                first = tlInfo(out, tl, first);
            }
        }
        out.append("]},");
        if (reportsDir != null) {
            Path dir = Path.of(reportsDir);
            Files.createDirectories(dir);
            Files.writeString(dir.resolve("etsi-validation-report.xml"), reports.getXmlValidationReport(), StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("detailed-report.xml"), reports.getXmlDetailedReport(), StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("diagnostic-data.xml"), reports.getXmlDiagnosticData(), StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("simple-report.xml"), reports.getXmlSimpleReport(), StandardCharsets.UTF_8);
            field(out, "reports_dir", dir.toString()).append(',');
        }
        field(out, "result", "COMPLETED");
        out.append('}');
        System.out.println(out);
    }

    static boolean tlInfo(StringBuilder out, TLInfo info, boolean first) {
        if (!first) {
            out.append(',');
        }
        out.append('{');
        field(out, "url", info.getUrl()).append(',');
        String territory = null;
        Integer sequence = null;
        String issue = null;
        String next = null;
        if (info.getParsingCacheInfo() != null && info.getParsingCacheInfo().isResultExist()) {
            territory = info.getParsingCacheInfo().getTerritory();
            sequence = info.getParsingCacheInfo().getSequenceNumber();
            issue = date(info.getParsingCacheInfo().getIssueDate());
            next = date(info.getParsingCacheInfo().getNextUpdateDate());
        }
        field(out, "territory", territory).append(',');
        out.append("\"sequence_number\":").append(sequence == null ? "null" : sequence.toString()).append(',');
        field(out, "issued", issue).append(',');
        field(out, "next_update", next).append(',');
        String indication = null;
        String signer = null;
        if (info.getValidationCacheInfo() != null && info.getValidationCacheInfo().isResultExist()) {
            indication = str(info.getValidationCacheInfo().getIndication());
            CertificateToken cert = info.getValidationCacheInfo().getSigningCertificate();
            signer = cert == null ? null : cert.getSubject().getRFC2253();
        }
        field(out, "signature_indication", indication).append(',');
        field(out, "signer", signer).append(',');
        field(out, "download_error", info.getDownloadCacheInfo() == null ? null
            : info.getDownloadCacheInfo().getExceptionMessage());
        out.append('}');
        return false;
    }

    static ProxyConfig proxyFromSystem() {
        String host = System.getProperty("https.proxyHost");
        String port = System.getProperty("https.proxyPort");
        if (host == null || port == null) {
            return null;
        }
        ProxyProperties props = new ProxyProperties();
        props.setHost(host);
        props.setPort(Integer.parseInt(port));
        String excluded = System.getProperty("http.nonProxyHosts");
        if (excluded != null) {
            props.setExcludedHosts(List.of(excluded.split("\\|")));
        }
        ProxyConfig config = new ProxyConfig();
        config.setHttpsProperties(props);
        config.setHttpProperties(props);
        return config;
    }

    static List<String> messages(List<?> items) {
        List<String> out = new ArrayList<>();
        if (items != null) {
            for (Object m : items) {
                if (m instanceof eu.europa.esig.dss.jaxb.object.Message msg) {
                    out.add(msg.getKey() + ": " + msg.getValue());
                } else {
                    out.add(String.valueOf(m));
                }
            }
        }
        return out;
    }

    static String str(Object o) {
        return o == null ? null : o.toString();
    }

    static String date(Date d) {
        return d == null ? null : d.toInstant().toString();
    }

    static String sha256(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    static StringBuilder field(StringBuilder out, String key, String value) {
        out.append('"').append(key).append("\":");
        if (value == null) {
            out.append("null");
        } else {
            quote(out, value);
        }
        return out;
    }

    static StringBuilder list(StringBuilder out, String key, List<String> values) {
        out.append('"').append(key).append("\":[");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                out.append(',');
            }
            quote(out, values.get(i));
        }
        return out.append(']');
    }

    static void quote(StringBuilder out, String s) {
        out.append('"');
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    static void fail(String code, String message) {
        StringBuilder out = new StringBuilder("{");
        field(out, "result", "ERROR").append(',');
        field(out, "error", code).append(',');
        field(out, "message", message);
        out.append('}');
        System.out.println(out);
        System.exit(2);
    }
}
