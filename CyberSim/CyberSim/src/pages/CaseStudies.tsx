import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { ShieldCheck, ArrowRight, BookOpen, AlertTriangle, Filter } from 'lucide-react';

interface CaseStudy {
  id: string;
  title: string;
  date: string;
  impact: string;
  category: 'web' | 'network' | 'system';
  summary: string;
  rootCause: string;
  mitreTag: string;
  cweTag: string;
  relatedLabId: string;
  takeaway: string;
}

export const CaseStudies: React.FC = () => {
  const [filterCategory, setFilterCategory] = useState<string>('all');

  const stories: CaseStudy[] = [
    {
      id: 'talktalk-sqli',
      title: 'TalkTalk Telecommunications SQLi Breach',
      date: 'October 2015',
      impact: '156,959 Personal Records & Bank Details',
      category: 'web',
      summary:
        'Teenage attackers used automated database scanning tools against legacy SQL query parameters on a TalkTalk customer portal. Insecure string concatenation allowed attackers to append tautologies and comment delimiters, bypassing authentication and extracting the entire backend database.',
      rootCause: 'Dynamic SQL string concatenation without prepared statements or parameterized query binding.',
      mitreTag: 'T1190',
      cweTag: 'CWE-89',
      relatedLabId: 'sqli',
      takeaway: 'Mandatory parameterized queries, least-privilege database user service accounts, and automated security scanning of legacy endpoints.',
    },
    {
      id: 'samy-xss',
      title: 'Samy MySpace Stored XSS Worm',
      date: 'October 2005',
      impact: '1+ Million Profiles Infected in Under 20 Hours',
      category: 'web',
      summary:
        'Samy Kamkar bypassed MySpace word filters using fragmented JavaScript inside profile CSS style tags. Any user viewing his profile executed the stored payload, secretly appending Samy as their hero and replicating the malicious code into their own profile page, creating the fastest spreading web worm in history.',
      rootCause: 'Rendering untrusted user profile text directly into the page DOM without context-aware HTML entity encoding or strict CSP.',
      mitreTag: 'T1059.007',
      cweTag: 'CWE-79',
      relatedLabId: 'xss',
      takeaway: 'Context-aware output encoding (escaping <, >, &, quotes), strict Content Security Policy (CSP) blocking inline scripts, and DOM sanitization.',
    },
    {
      id: 'first-american-idor',
      title: 'First American Financial 885M Document IDOR Leak',
      date: 'May 2019',
      impact: '885 Million Sensitive Mortgage & Bank Documents',
      category: 'web',
      summary:
        'A critical Insecure Direct Object Reference (IDOR) flaw in the company\'s web portal allowed anyone with a valid document link to increment or decrement the sequential 9-digit document integer in the URL to view tax records, social security numbers, and bank account images without authentication.',
      rootCause: 'Relying solely on sequential public object identifiers without verifying that the authenticated user owns the requested record.',
      mitreTag: 'T1552',
      cweTag: 'CWE-639',
      relatedLabId: 'idor',
      takeaway: 'Server-side record ownership authorization checks on every request, paired with non-sequential UUIDv4 resource identifiers.',
    },
    {
      id: 'kaminsky-dns',
      title: 'Kaminsky DNS Cache Poisoning Vulnerability',
      date: 'July 2008',
      impact: 'Global Internet Domain Resolution Manipulation',
      category: 'network',
      summary:
        'Dan Kaminsky revealed a fundamental flaw in recursive DNS: by querying random nonexistent subdomains, an attacker could rapidly flood the recursive resolver with forged UDP responses until matching the 16-bit transaction ID, permanently injecting fraudulent authority NS records and hijacking entire internet domains.',
      rootCause: 'Unauthenticated UDP DNS responses with predictable source ports and easily brute-forced 16-bit transaction IDs.',
      mitreTag: 'T1557',
      cweTag: 'CWE-345',
      relatedLabId: 'dns-spoofing',
      takeaway: 'Source port randomization, DNSSEC cryptographic signature validation (RRSIG), and DNS-over-HTTPS (DoH).',
    },
    {
      id: 'dyn-mirai-synflood',
      title: 'Dyn DNS Mirai Botnet SYN Flood Outbreak',
      date: 'October 2016',
      impact: 'Major US Internet Outage (Twitter, GitHub, Netflix, Reddit)',
      category: 'network',
      summary:
        'Threat actors leveraged tens of thousands of compromised IoT devices (cameras, DVRs) to generate a massive multi-vector DDoS attack exceeding 1.2 Tbps against Dyn DNS infrastructure. High-rate TCP SYN floods overwhelmed kernel half-open connection tables, preventing legitimate users from resolving domain names across the US eastern seaboard.',
      rootCause: 'Server memory and backlog exhaustion from half-open TCP connections awaiting missing final ACKs.',
      mitreTag: 'T1498',
      cweTag: 'CWE-400',
      relatedLabId: 'syn-flood',
      takeaway: 'Kernel SYN cookies (syncookies=1), anycast network routing, and upstream automated rate-limiting scrubbing centers.',
    },
    {
      id: 'diginotar-arp-mitm',
      title: 'DigiNotar CA Compromise & Subnet ARP Spoofing',
      date: 'July 2011',
      impact: '300,000+ Iranian Citizens Intercepted via Rogue SSL',
      category: 'network',
      summary:
        'Adversaries breached the Dutch certificate authority DigiNotar and utilized ARP spoofing on internal network switches to intercept traffic between servers and cryptographic hardware security modules (HSMs). The attackers minted over 500 rogue wildcard SSL certificates, enabling massive MITM surveillance of Google and Skype users.',
      rootCause: 'Unauthenticated, stateless ARP protocol on flat internal subnets lacking Dynamic ARP Inspection.',
      mitreTag: 'T1557.002',
      cweTag: 'CWE-300',
      relatedLabId: 'arp-spoofing',
      takeaway: 'Dynamic ARP Inspection (DAI) bound to DHCP snooping, 802.1X port authentication, and static ARP binding on critical infrastructure.',
    },
    {
      id: 'moxie-sslstrip',
      title: 'SSLStrip Public Network Downgrade Demonstration',
      date: 'February 2009',
      impact: 'Harvesting Hundreds of Credentials Without SSL Warnings',
      category: 'network',
      summary:
        'At Black Hat DC, security researcher Moxie Marlinspike debuted SSLStrip on a local network. The tool intercepted unencrypted HTTP 301/302 redirects, establishing an upstream HTTPS connection to the real server while serving cleartext HTTP to the victim. Over 24 hours, the proxy silently intercepted 117 email credentials and bank logins without raising a single browser warning.',
      rootCause: 'Initial insecure HTTP navigation over port 80 prior to HTTPS redirect, combined with lack of browser-enforced HSTS.',
      mitreTag: 'T1557.001',
      cweTag: 'CWE-319',
      relatedLabId: 'ssl-stripping',
      takeaway: 'HTTP Strict Transport Security (HSTS) with the preload directive, forcing browsers to communicate strictly over HTTPS.',
    },
    {
      id: 'firesheep-session-hijacking',
      title: 'Firesheep Public Wi-Fi Cookie Theft Demonstration',
      date: 'October 2010',
      impact: 'Single-Click Account Takeovers Across Facebook & Twitter',
      category: 'web',
      summary:
        'Eric Butler released Firesheep, a Firefox extension that passively sniffed unencrypted HTTP packets over open public Wi-Fi. The extension detected session cookies sent over HTTP (even if the user logged in over HTTPS) and added the victim\'s avatar to a sidebar. Clicking the avatar instantly hijacked the victim\'s active session.',
      rootCause: 'Transmitting session cookies over unencrypted HTTP channels due to missing Secure flags and partial HTTPS adoption.',
      mitreTag: 'T1539',
      cweTag: 'CWE-614',
      relatedLabId: 'session-hijacking',
      takeaway: 'Universal HTTPS enforcement, `Secure` cookie attributes, `HttpOnly` flags, and frequent session token rotation.',
    },
    {
      id: 'equifax-struts',
      title: 'Equifax Apache Struts Remote Command Injection',
      date: 'September 2017',
      impact: '147.9 Million Consumers\' Personally Identifiable Info',
      category: 'web',
      summary:
        'Attackers exploited an unpatched OGNL command injection vulnerability in the Jakarta Multipart parser of Apache Struts (CVE-2017-5638). Crafted Content-Type HTTP headers forced internal servers to execute arbitrary shell commands, allowing threat actors to query internal backend databases undetected for 76 days.',
      rootCause: 'Passing untrusted HTTP header input into an expression evaluator that executed operating system shell commands.',
      mitreTag: 'T1059',
      cweTag: 'CWE-78',
      relatedLabId: 'command-injection',
      takeaway: 'Input allowlisting, eliminating shell execution wrappers, running services in least-privilege containers, and automated CVE patching.',
    },
    {
      id: 'target-port-scan',
      title: 'Target Corporation Network Reconnaissance & Lateral Pivot',
      date: 'November 2013',
      impact: '40 Million Payment Card Numbers Stolen',
      category: 'network',
      summary:
        'After gaining initial foothold through stolen HVAC contractor credentials, attackers performed internal port scanning across Target\'s flat corporate network. They discovered unsegmented point-of-sale (POS) terminal servers and installed memory-scraping malware across thousands of cash registers.',
      rootCause: 'Lack of internal network segmentation and absence of ingress/egress firewall filtering between vendor subnets and POS networks.',
      mitreTag: 'T1046',
      cweTag: 'CWE-200',
      relatedLabId: 'port-scan',
      takeaway: 'Zero-trust network microsegmentation, default-deny stateful firewall policies, and closing unneeded management ports.',
    },
  ];

  const filteredStories = stories.filter((s) => {
    if (filterCategory !== 'all' && s.category !== filterCategory) return false;
    return true;
  });

  return (
    <div className="max-w-5xl mx-auto px-4 md:px-8 py-8 w-full space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-cyber-border">
        <div>
          <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-info/10 border border-info/30 text-info text-xs font-mono font-semibold mb-2">
            <BookOpen className="w-3.5 h-3.5" />
            <span>HISTORICAL INCIDENT ARCHIVE</span>
          </div>
          <h1 className="text-2xl font-bold text-white tracking-tight">
            Real-World Breach Case Studies
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Analyze landmark cybersecurity breaches, understand their technical root causes, and practice reproducing and defending against them in CyberSim.
          </p>
        </div>

        {/* Filter Pills */}
        <div className="flex items-center gap-1.5 bg-cyber-panel p-1 rounded-xl border border-cyber-border shrink-0">
          {[
            { id: 'all', label: 'All Incidents' },
            { id: 'web', label: 'Web Breaches' },
            { id: 'network', label: 'Network Attacks' },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => setFilterCategory(tab.id)}
              className={`px-3 py-1 rounded-lg text-xs font-semibold transition-all ${
                filterCategory === tab.id
                  ? 'bg-info/20 text-info border border-info/40 shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Case Study Cards */}
      <div className="space-y-5">
        {filteredStories.map((story) => (
          <div
            key={story.id}
            className="p-5 md:p-6 rounded-2xl bg-cyber-panel border border-cyber-border hover:border-info/40 transition-all shadow-lg space-y-4 group"
          >
            {/* Header: Title, Date, Impact */}
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="text-[10px] font-mono uppercase tracking-wider text-info px-2 py-0.5 rounded bg-info/10 border border-info/20 font-bold">
                    {story.category}
                  </span>
                  <h3 className="text-base md:text-lg font-bold text-white group-hover:text-info transition-colors">
                    {story.title}
                  </h3>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                  <span>{story.date}</span>
                  <span>•</span>
                  <span className="text-purple-300">MITRE: {story.mitreTag}</span>
                  <span>•</span>
                  <span className="text-amber-300">CWE: {story.cweTag}</span>
                </div>
              </div>

              <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-attacker/10 border border-attacker/30 text-attacker text-xs font-mono font-semibold shrink-0">
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Impact: {story.impact}</span>
              </div>
            </div>

            {/* Incident Summary */}
            <p className="text-xs text-slate-300 leading-relaxed font-sans">
              {story.summary}
            </p>

            {/* Root Cause & Remediation */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
              <div className="p-3 rounded-xl bg-cyber-card border border-cyber-border text-xs space-y-1">
                <span className="font-mono text-[10px] font-bold text-attacker uppercase tracking-wider">
                  Root Cause Flaw:
                </span>
                <p className="text-[11px] text-slate-300 leading-relaxed">
                  {story.rootCause}
                </p>
              </div>

              <div className="p-3 rounded-xl bg-emerald-950/20 border border-defender/30 text-xs space-y-1">
                <span className="font-mono text-[10px] font-bold text-defender uppercase tracking-wider flex items-center gap-1">
                  <ShieldCheck className="w-3 h-3 text-defender" />
                  <span>Architectural Remediation:</span>
                </span>
                <p className="text-[11px] text-emerald-200/90 leading-relaxed">
                  {story.takeaway}
                </p>
              </div>
            </div>

            {/* Launch Lab Action */}
            <div className="pt-2 flex items-center justify-between border-t border-cyber-border/60">
              <span className="text-[11px] text-slate-500 font-mono hidden sm:inline">
                Interactive Lab Target: <strong className="text-slate-400">{story.relatedLabId}</strong>
              </span>

              <Link
                to={`/lab/${story.relatedLabId}`}
                className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-info/10 hover:bg-info text-info hover:text-white border border-info/30 hover:border-info text-xs font-semibold transition-all shadow-sm group-hover:bg-info group-hover:text-white"
              >
                <span>Practice This Attack in Lab</span>
                <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
              </Link>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
