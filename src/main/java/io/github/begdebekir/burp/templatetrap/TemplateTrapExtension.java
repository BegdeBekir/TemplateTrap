package io.github.begdebekir.burp.templatetrap;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

/** TemplateTrap — server-side template injection detection and engine fingerprinting. */
public class TemplateTrapExtension implements BurpExtension {
    static final String NAME = "TemplateTrap";
    static final String BG = "Server-side template injection (SSTI) occurs when user input is concatenated into a template instead of being passed as data. "
            + "The template engine then evaluates attacker expressions, which in most engines leads to remote code execution.";
    static final String FIX = "Never build templates from user input. Pass input as template variables, use a logic-less or sandboxed engine, "
            + "and keep the template engine up to date.";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private JCheckBox errorProbe;
    private final AtomicInteger n = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "templatetrap", 3);
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_INSERTION_POINT);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            errorProbe = new JCheckBox("Also send error-provoking polyglot " + Ssti.ERROR_POLYGLOT, Ui.prefBool(api, "tt.err", true));
            errorProbe.addActionListener(e -> Ui.savePrefBool(api, "tt.err", errorProbe.isSelected()));
            table = new ResultsTable(api, new String[]{"#", "URL", "Parameter", "Result", "Syntax", "Engine", "Evidence"},
                    new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
            table.persistIn("table");
            table.setColumnWidths(40, 360, 140, 110, 90, 240, 220);
            JPanel top = new JPanel(new BorderLayout());
            top.add(Ui.header("TemplateTrap — SSTI detector",
                    "Right-click a request → <b>Probe for template injection</b>. Tests " + Ssti.FAMILIES.size()
                            + " template syntaxes with random arithmetic, re-confirms hits, then fingerprints the engine. Also runs during active scans."), BorderLayout.NORTH);
            top.add(Ui.row(errorProbe), BorderLayout.SOUTH);
            JPanel root = new JPanel(new BorderLayout());
            root.add(top, BorderLayout.NORTH);
            root.add(table, BorderLayout.CENTER);
            Ui.themed(api, root);
            api.userInterface().registerSuiteTab(NAME, root);
        });
        api.logging().logToOutput(NAME + " loaded.");
    }

    boolean errorsEnabled() {
        return errorProbe == null || errorProbe.isSelected();
    }

    AuditIssue toIssue(HttpRequestResponse base, String param, Ssti.Result r, HttpRequestResponse evidence) {
        return toIssue(base, param, r, evidence, List.of(), List.of());
    }

    AuditIssue toIssue(HttpRequestResponse base, String param, Ssti.Result r, HttpRequestResponse evidence,
                       List<Ssti.Impact> impacts, List<HttpRequestResponse> impactEvidence) {
        if (r.confirmed()) {
            StringBuilder imp = new StringBuilder();
            String next = null;
            if (!impacts.isEmpty()) {
                List<String> items = new ArrayList<>();
                for (Ssti.Impact i : impacts) {
                    items.add("<b>" + Text.html(i.label()) + "</b>: " + Issues.code(i.payload()) + " returned " + Issues.code(i.output())
                            + " &mdash; " + Text.html(i.meaning()));
                    if (next == null && !i.nextStep().isEmpty()) next = i.nextStep();
                }
                imp.append("<br><br><b>Impact proof</b> (read-only expressions, no command was run):").append(Issues.ul(items));
                if (next != null) imp.append("Code execution is very likely. With permission, the usual next step is ").append(Issues.code(next)).append('.');
            } else {
                imp.append("<br><br>Escalate with engine-specific payloads (e.g. PayloadsAllTheThings / HackTricks SSTI) to demonstrate code execution.");
            }
            List<HttpRequestResponse> ev = new ArrayList<>();
            ev.add(evidence);
            ev.addAll(impactEvidence);
            return Issues.issue("Server-side template injection (" + r.engine() + ")",
                    "The parameter " + Issues.code(param) + " is evaluated by a template engine.<br><br>"
                            + "<b>Syntax:</b> " + Issues.code(r.family()) + "<br><b>Payload:</b> " + Issues.code(r.payload())
                            + "<br><b>Evidence:</b> " + Issues.code(r.evidence()) + " appeared in the response (confirmed twice with random numbers)"
                            + "<br><b>Engine:</b> " + Text.html(r.engine()) + imp,
                    FIX, BG, base, AuditIssueSeverity.HIGH, impacts.isEmpty() ? AuditIssueConfidence.FIRM : AuditIssueConfidence.CERTAIN,
                    ev.toArray(new HttpRequestResponse[0]));
        }
        return Issues.issue("Template engine error triggered (" + r.engine() + ")",
                "Sending the polyglot " + Issues.code(r.payload()) + " in " + Issues.code(param)
                        + " produced a template engine error (" + Text.html(r.engine()) + "). The input probably reaches a template parser: test manually for SSTI.",
                FIX, BG, base, AuditIssueSeverity.MEDIUM, AuditIssueConfidence.TENTATIVE, evidence);
    }

    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return "TemplateTrap SSTI"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            String baseline = Net.body(base);
            Map<String, HttpRequestResponse> sent = new HashMap<>();
            Function<String, String> send = payload -> {
                HttpRequestResponse rr = Net.send(http, ip.buildHttpRequestWithPayload(ByteArray.byteArray(payload)));
                if (rr == null) return null;
                sent.put(payload, rr);
                return rr.response().bodyToString();
            };
            Ssti.Result r = Ssti.probe(send, baseline, errorsEnabled(), ip.baseValue());
            if (r == null) return AuditResult.auditResult();
            List<Ssti.Impact> impacts = r.confirmed() ? Ssti.impact(send, baseline, r.engine()) : List.of();
            return AuditResult.auditResult(toIssue(base, ip.name(), r, evidenceFor(r, sent.get(r.payload()), r.payload()), impacts, impactEvidence(impacts, sent)));
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    static List<HttpRequestResponse> impactEvidence(List<Ssti.Impact> impacts, Map<String, HttpRequestResponse> sent) {
        List<HttpRequestResponse> out = new ArrayList<>();
        for (Ssti.Impact i : impacts) {
            HttpRequestResponse rr = sent.get(i.payload());
            if (rr != null) out.add(Issues.markResponse(rr, i.output()));
        }
        return out;
    }

    static HttpRequestResponse evidenceFor(Ssti.Result r, HttpRequestResponse rr, String requestNeedle) {
        if (rr == null) return null;
        String product = r.evidence().contains("= ") ? r.evidence().substring(r.evidence().indexOf("= ") + 2) : null;
        HttpRequestResponse marked = Issues.markRequest(rr, requestNeedle);
        return product == null ? marked : Issues.markResponse(marked, product);
    }

    void probeAll(HttpRequestResponse original) {
        HttpRequest req = original.request();
        HttpRequestResponse base = Net.ok(original) ? original : Net.send(api, req);
        if (base == null) return;
        String baseline = Net.body(base);
        List<ParsedHttpParameter> params = Net.injectable(req, false);
        if (params.isEmpty()) api.logging().logToOutput("TemplateTrap: no parameters in " + req.url());
        for (ParsedHttpParameter p : params) {
            Map<String, HttpRequestResponse> sent = new LinkedHashMap<>();
            Function<String, String> send = payload -> {
                HttpRequestResponse rr = Net.send(api, Net.withParamValue(req, p, payload));
                if (rr == null) return null;
                sent.put(payload, rr);
                return rr.response().bodyToString();
            };
            Ssti.Result r = Ssti.probe(send, baseline, errorsEnabled(), java.net.URLDecoder.decode(p.value().replace("+", "%2B"), java.nio.charset.StandardCharsets.UTF_8));
            String name = p.name() + " (" + p.type() + ")";
            if (r == null) {
                HttpRequestResponse lastSent = null;
                for (HttpRequestResponse x : sent.values()) lastSent = x;
                table.add(new Object[]{n.incrementAndGet(), Text.truncate(req.url(), 160), name, "not vulnerable", "-", "-", sent.size() + " probes"}, null, "Last probe", lastSent);
                continue;
            }
            HttpRequestResponse ev = evidenceFor(r, sent.get(r.payload()), Net.encodeFor(p.type(), r.payload()));
            List<Ssti.Impact> impacts = r.confirmed() ? Ssti.impact(send, baseline, r.engine()) : List.of();
            String evText = r.evidence();
            for (Ssti.Impact i : impacts) evText += "; " + i.label() + ": " + i.output();
            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            msgs.put("Evidence", ev);
            List<HttpRequestResponse> impEv = impactEvidence(impacts, sent);
            for (int k = 0; k < impEv.size(); k++) msgs.put("Impact " + (k + 1), impEv.get(k));
            table.add(new Object[]{n.incrementAndGet(), Text.truncate(req.url(), 160), name,
                    r.confirmed() ? (impacts.isEmpty() ? "SSTI CONFIRMED" : "SSTI + IMPACT PROVEN") : "template error",
                    r.family(), r.engine(), evText}, r.confirmed() ? ResultsTable.RED : ResultsTable.ORANGE, msgs);
            try {
                api.siteMap().add(toIssue(base, p.name(), r, ev, impacts, impEv));
            } catch (Exception ignored) {
                // Community edition
            }
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("TemplateTrap: probe for template injection (" + sel.size() + ")");
            item.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> probeAll(rr))));
            return List.of(item);
        }
    }
}
