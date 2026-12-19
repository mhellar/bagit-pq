use crate::custody::CustodyChainFile;
use crate::rfc3161::TimestampManifestFile;
use crate::{PayloadEntry, PqcSignatureFile};

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub struct PremisExportInput<'a> {
    pub bag_name: &'a str,
    pub bag_version: &'a str,
    pub generated_utc: &'a str,
    pub software_agent: &'a str,
    pub payload_oxum: &'a str,
    pub merkle_root_sha3_512: Option<&'a str>,
    pub bag_info: &'a [(String, String)],
    pub entries: &'a [PayloadEntry],
    pub primary_sig: Option<&'a PqcSignatureFile>,
    pub custody: Option<&'a CustodyChainFile>,
    pub timestamps: Option<&'a TimestampManifestFile>,
    pub live_verify_outcome: Option<&'a str>, // e.g. Some("pass") when --verify ran
}

/// Generate a Library of Congress PREMIS 3.0 XML preservation document covering:
/// - Bag representation object & all payload file objects with multi-hash `<fixity>` + `CIDv1`
/// - `<event>` records for fixity calculation, primary PQC signature, custody co-signatures,
///   RFC 3161 timestamping/renewals, and optional live validation
/// - `<agent>` records for `bagit-pq`, signing parties, and TSAs
pub fn build_premis_xml(inp: &PremisExportInput<'_>) -> String {
    let mut xml = String::with_capacity(4096 + inp.entries.len() * 768);
    let rep_id = format!("bag:{}", inp.bag_name);
    let sw_agent_id = format!("agent:software:{}", inp.software_agent.replace(' ', "_"));

    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<premis xmlns=\"http://www.loc.gov/premis/v3\"\n");
    xml.push_str("        xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n");
    xml.push_str("        xsi:schemaLocation=\"http://www.loc.gov/premis/v3 http://www.loc.gov/standards/premis/premis.xsd\"\n");
    xml.push_str("        version=\"3.0\">\n\n");

    // 1. Representation Object (the BagIt intellectual package)
    xml.push_str("  <object xsi:type=\"representation\">\n");
    xml.push_str("    <objectIdentifier>\n");
    xml.push_str("      <objectIdentifierType>local-bag</objectIdentifierType>\n");
    xml.push_str(&format!(
        "      <objectIdentifierValue>{}</objectIdentifierValue>\n",
        xml_escape(&rep_id)
    ));
    xml.push_str("    </objectIdentifier>\n");
    if let Some(root) = inp.merkle_root_sha3_512 {
        xml.push_str("    <objectIdentifier>\n");
        xml.push_str("      <objectIdentifierType>SHA3-512-Merkle-Root</objectIdentifierType>\n");
        xml.push_str(&format!(
            "      <objectIdentifierValue>{}</objectIdentifierValue>\n",
            xml_escape(root)
        ));
        xml.push_str("    </objectIdentifier>\n");
    }
    for (k, v) in inp.bag_info {
        if k == "External-Identifier" {
            xml.push_str("    <objectIdentifier>\n");
            xml.push_str("      <objectIdentifierType>External-Identifier</objectIdentifierType>\n");
            xml.push_str(&format!(
                "      <objectIdentifierValue>{}</objectIdentifierValue>\n",
                xml_escape(v)
            ));
            xml.push_str("    </objectIdentifier>\n");
        }
    }
    xml.push_str("    <significantProperties>\n");
    xml.push_str("      <significantPropertiesType>RFC-8493-Payload-Oxum</significantPropertiesType>\n");
    xml.push_str(&format!(
        "      <significantPropertiesValue>{}</significantPropertiesValue>\n",
        xml_escape(inp.payload_oxum)
    ));
    xml.push_str("    </significantProperties>\n");
    xml.push_str("    <significantProperties>\n");
    xml.push_str("      <significantPropertiesType>BagIt-Version</significantPropertiesType>\n");
    xml.push_str(&format!(
        "      <significantPropertiesValue>{}</significantPropertiesValue>\n",
        xml_escape(inp.bag_version)
    ));
    xml.push_str("    </significantProperties>\n");
    for e in inp.entries {
        xml.push_str("    <relationship>\n");
        xml.push_str("      <relationshipType>structural</relationshipType>\n");
        xml.push_str("      <relationshipSubType>includes</relationshipSubType>\n");
        xml.push_str("      <relatedObjectIdentifier>\n");
        xml.push_str("        <relatedObjectIdentifierType>bag-relpath</relatedObjectIdentifierType>\n");
        xml.push_str(&format!(
            "        <relatedObjectIdentifierValue>{}</relatedObjectIdentifierValue>\n",
            xml_escape(&e.path)
        ));
        xml.push_str("      </relatedObjectIdentifier>\n");
        xml.push_str("    </relationship>\n");
    }
    xml.push_str("  </object>\n\n");

    // 2. File Objects (every payload file with multi-hash fixity + CIDv1)
    for e in inp.entries {
        xml.push_str("  <object xsi:type=\"file\">\n");
        xml.push_str("    <objectIdentifier>\n");
        xml.push_str("      <objectIdentifierType>bag-relpath</objectIdentifierType>\n");
        xml.push_str(&format!(
            "      <objectIdentifierValue>{}</objectIdentifierValue>\n",
            xml_escape(&e.path)
        ));
        xml.push_str("    </objectIdentifier>\n");
        if !e.cidv1.is_empty() {
            xml.push_str("    <objectIdentifier>\n");
            xml.push_str("      <objectIdentifierType>IPLD-CIDv1-sha3-512</objectIdentifierType>\n");
            xml.push_str(&format!(
                "      <objectIdentifierValue>{}</objectIdentifierValue>\n",
                xml_escape(&e.cidv1)
            ));
            xml.push_str("    </objectIdentifier>\n");
        }
        xml.push_str("    <objectCharacteristics>\n");
        let fixities = [
            ("SHA-512", &e.sha512),
            ("SHA3-512", &e.sha3_512),
            ("SHA-256", &e.sha256),
            ("BLAKE3", &e.blake3),
            ("MD5", &e.md5),
            ("SHA-1", &e.sha1),
        ];
        for (alg, digest) in fixities {
            if !digest.is_empty() {
                xml.push_str("      <fixity>\n");
                xml.push_str(&format!(
                    "        <messageDigestAlgorithm>{alg}</messageDigestAlgorithm>\n"
                ));
                xml.push_str(&format!(
                    "        <messageDigest>{}</messageDigest>\n",
                    xml_escape(digest)
                ));
                xml.push_str(&format!(
                    "        <messageDigestOriginator>{}</messageDigestOriginator>\n",
                    xml_escape(inp.software_agent)
                ));
                xml.push_str("      </fixity>\n");
            }
        }
        xml.push_str(&format!("      <size>{}</size>\n", e.bytes));
        xml.push_str("      <format>\n");
        xml.push_str("        <formatDesignation>\n");
        xml.push_str("          <formatName>application/octet-stream</formatName>\n");
        xml.push_str("        </formatDesignation>\n");
        xml.push_str("      </format>\n");
        xml.push_str("    </objectCharacteristics>\n");
        xml.push_str(&format!(
            "    <originalName>{}</originalName>\n",
            xml_escape(&e.path)
        ));
        xml.push_str("  </object>\n");
    }
    xml.push('\n');

    // Collect agents as we emit events
    let mut extra_agents: Vec<(String, String, String, String)> = Vec::new(); // (id, name, type, note)

    // 3a. Fixity & Merkle Calculation Event
    let bagging_date = inp
        .bag_info
        .iter()
        .find(|(k, _)| k == "Bagging-Date")
        .map(|(_, v)| v.as_str())
        .unwrap_or(inp.generated_utc);
    xml.push_str("  <event>\n");
    xml.push_str("    <eventIdentifier>\n");
    xml.push_str("      <eventIdentifierType>local</eventIdentifierType>\n");
    xml.push_str("      <eventIdentifierValue>event:fixity-calculation</eventIdentifierValue>\n");
    xml.push_str("    </eventIdentifier>\n");
    xml.push_str("    <eventType>message digest calculation</eventType>\n");
    xml.push_str(&format!(
        "    <eventDateTime>{}</eventDateTime>\n",
        xml_escape(bagging_date)
    ));
    xml.push_str("    <eventDetailInformation>\n");
    xml.push_str(&format!(
        "      <eventDetail>RFC 8493 BagIt {} multi-hash fixity calculation (Payload-Oxum {}){}</eventDetail>\n",
        xml_escape(inp.bag_version),
        xml_escape(inp.payload_oxum),
        inp.merkle_root_sha3_512
            .map(|r| format!(" with SHA3-512 Merkle root {r}"))
            .unwrap_or_default()
    ));
    xml.push_str("    </eventDetailInformation>\n");
    xml.push_str("    <eventOutcomeInformation>\n");
    xml.push_str("      <eventOutcome>pass</eventOutcome>\n");
    xml.push_str("    </eventOutcomeInformation>\n");
    xml.push_str("    <linkingAgentIdentifier>\n");
    xml.push_str("      <linkingAgentIdentifierType>software</linkingAgentIdentifierType>\n");
    xml.push_str(&format!(
        "      <linkingAgentIdentifierValue>{}</linkingAgentIdentifierValue>\n",
        xml_escape(&sw_agent_id)
    ));
    xml.push_str("    </linkingAgentIdentifier>\n");
    xml.push_str("    <linkingObjectIdentifier>\n");
    xml.push_str("      <linkingObjectIdentifierType>local-bag</linkingObjectIdentifierType>\n");
    xml.push_str(&format!(
        "      <linkingObjectIdentifierValue>{}</linkingObjectIdentifierValue>\n",
        xml_escape(&rep_id)
    ));
    xml.push_str("    </linkingObjectIdentifier>\n");
    xml.push_str("  </event>\n");

    // 3b. Primary PQC Signature Event
    if let Some(sig) = inp.primary_sig {
        let signer_id = format!(
            "agent:pqc-key:{}",
            &sig.public_key_sha512[..16.min(sig.public_key_sha512.len())]
        );
        extra_agents.push((
            signer_id.clone(),
            format!("Primary Signer ({})", sig.standard),
            "organization".to_string(),
            format!("Public Key SHA-512: {}", sig.public_key_sha512),
        ));
        xml.push_str("  <event>\n");
        xml.push_str("    <eventIdentifier>\n");
        xml.push_str("      <eventIdentifierType>local</eventIdentifierType>\n");
        xml.push_str("      <eventIdentifierValue>event:pqc-signature-primary</eventIdentifierValue>\n");
        xml.push_str("    </eventIdentifier>\n");
        xml.push_str("    <eventType>digital signature creation</eventType>\n");
        xml.push_str(&format!(
            "    <eventDateTime>{}</eventDateTime>\n",
            xml_escape(bagging_date)
        ));
        xml.push_str("    <eventDetailInformation>\n");
        xml.push_str(&format!(
            "      <eventDetail>Signed {} with {} ({} bytes); Public Key SHA-512: {}</eventDetail>\n",
            xml_escape(&sig.signed_file),
            xml_escape(&sig.standard),
            sig.signature_bytes,
            xml_escape(&sig.public_key_sha512)
        ));
        xml.push_str("    </eventDetailInformation>\n");
        xml.push_str("    <eventOutcomeInformation>\n");
        xml.push_str("      <eventOutcome>pass</eventOutcome>\n");
        xml.push_str("    </eventOutcomeInformation>\n");
        xml.push_str("    <linkingAgentIdentifier>\n");
        xml.push_str("      <linkingAgentIdentifierType>pqc-pubkey-sha512</linkingAgentIdentifierType>\n");
        xml.push_str(&format!(
            "      <linkingAgentIdentifierValue>{}</linkingAgentIdentifierValue>\n",
            xml_escape(&signer_id)
        ));
        xml.push_str("      <linkingAgentRole>signer</linkingAgentRole>\n");
        xml.push_str("    </linkingAgentIdentifier>\n");
        xml.push_str("    <linkingObjectIdentifier>\n");
        xml.push_str("      <linkingObjectIdentifierType>local-bag</linkingObjectIdentifierType>\n");
        xml.push_str(&format!(
            "      <linkingObjectIdentifierValue>{}</linkingObjectIdentifierValue>\n",
            xml_escape(&rep_id)
        ));
        xml.push_str("    </linkingObjectIdentifier>\n");
        xml.push_str("  </event>\n");
    }

    // 3c. Chain-of-Custody Co-Signature Events
    if let Some(custody) = inp.custody {
        for att in &custody.attestations {
            let aid = format!(
                "agent:custody:{}:{}",
                att.seq,
                &att.public_key_sha512[..12.min(att.public_key_sha512.len())]
            );
            extra_agents.push((
                aid.clone(),
                format!("{} ({})", att.signer, att.role),
                "organization".to_string(),
                format!(
                    "{}; Public Key SHA-512: {}",
                    att.standard, att.public_key_sha512
                ),
            ));
            xml.push_str("  <event>\n");
            xml.push_str("    <eventIdentifier>\n");
            xml.push_str("      <eventIdentifierType>local</eventIdentifierType>\n");
            xml.push_str(&format!(
                "      <eventIdentifierValue>event:custody-cosign-{}</eventIdentifierValue>\n",
                att.seq
            ));
            xml.push_str("    </eventIdentifier>\n");
            xml.push_str("    <eventType>digital signature creation</eventType>\n");
            xml.push_str(&format!(
                "    <eventDateTime>{}</eventDateTime>\n",
                xml_escape(&att.timestamp_utc)
            ));
            xml.push_str("    <eventDetailInformation>\n");
            xml.push_str(&format!(
                "      <eventDetail>Chain-of-custody link #{} by {} [{}]: {} (Algorithm: {}; PubKey SHA-512: {}; Attestation SHA-512: {})</eventDetail>\n",
                att.seq,
                xml_escape(&att.signer),
                xml_escape(&att.role),
                xml_escape(&att.note),
                xml_escape(&att.standard),
                xml_escape(&att.public_key_sha512),
                xml_escape(&att.attestation_sha512)
            ));
            xml.push_str("    </eventDetailInformation>\n");
            xml.push_str("    <eventOutcomeInformation>\n");
            xml.push_str("      <eventOutcome>pass</eventOutcome>\n");
            xml.push_str("    </eventOutcomeInformation>\n");
            xml.push_str("    <linkingAgentIdentifier>\n");
            xml.push_str("      <linkingAgentIdentifierType>custody-signer</linkingAgentIdentifierType>\n");
            xml.push_str(&format!(
                "      <linkingAgentIdentifierValue>{}</linkingAgentIdentifierValue>\n",
                xml_escape(&aid)
            ));
            xml.push_str(&format!(
                "      <linkingAgentRole>{}</linkingAgentRole>\n",
                xml_escape(&att.role)
            ));
            xml.push_str("    </linkingAgentIdentifier>\n");
            xml.push_str("    <linkingObjectIdentifier>\n");
            xml.push_str("      <linkingObjectIdentifierType>local-bag</linkingObjectIdentifierType>\n");
            xml.push_str(&format!(
                "      <linkingObjectIdentifierValue>{}</linkingObjectIdentifierValue>\n",
                xml_escape(&rep_id)
            ));
            xml.push_str("    </linkingObjectIdentifier>\n");
            xml.push_str("  </event>\n");
        }
    }

    // 3d. RFC 3161 Trusted Timestamp Events
    if let Some(ts) = inp.timestamps {
        for rec in &ts.records {
            let tsa_id = format!("agent:tsa:{}", rec.seq);
            extra_agents.push((
                tsa_id.clone(),
                format!("RFC 3161 TSA ({})", rec.tsa_url),
                "organization".to_string(),
                format!("Serial {}, TSR SHA-512: {}", rec.serial_hex, rec.tsr_sha512),
            ));
            xml.push_str("  <event>\n");
            xml.push_str("    <eventIdentifier>\n");
            xml.push_str("      <eventIdentifierType>local</eventIdentifierType>\n");
            xml.push_str(&format!(
                "      <eventIdentifierValue>event:rfc3161-timestamp-{}</eventIdentifierValue>\n",
                rec.seq
            ));
            xml.push_str("    </eventIdentifier>\n");
            xml.push_str("    <eventType>timestamping</eventType>\n");
            xml.push_str(&format!(
                "    <eventDateTime>{}</eventDateTime>\n",
                xml_escape(&rec.gen_time_utc)
            ));
            xml.push_str("    <eventDetailInformation>\n");
            xml.push_str(&format!(
                "      <eventDetail>RFC 3161 {} timestamp #{} via {} (Serial {}; SHA-512 imprint: {}; token file: {})</eventDetail>\n",
                xml_escape(&rec.kind),
                rec.seq,
                xml_escape(&rec.tsa_url),
                xml_escape(&rec.serial_hex),
                xml_escape(&rec.message_imprint_sha512),
                xml_escape(&rec.tsr_file)
            ));
            xml.push_str("    </eventDetailInformation>\n");
            xml.push_str("    <eventOutcomeInformation>\n");
            xml.push_str("      <eventOutcome>pass</eventOutcome>\n");
            xml.push_str("    </eventOutcomeInformation>\n");
            xml.push_str("    <linkingAgentIdentifier>\n");
            xml.push_str("      <linkingAgentIdentifierType>tsa</linkingAgentIdentifierType>\n");
            xml.push_str(&format!(
                "      <linkingAgentIdentifierValue>{}</linkingAgentIdentifierValue>\n",
                xml_escape(&tsa_id)
            ));
            xml.push_str("      <linkingAgentRole>timestamp authority</linkingAgentRole>\n");
            xml.push_str("    </linkingAgentIdentifier>\n");
            xml.push_str("    <linkingObjectIdentifier>\n");
            xml.push_str("      <linkingObjectIdentifierType>local-bag</linkingObjectIdentifierType>\n");
            xml.push_str(&format!(
                "      <linkingObjectIdentifierValue>{}</linkingObjectIdentifierValue>\n",
                xml_escape(&rep_id)
            ));
            xml.push_str("    </linkingObjectIdentifier>\n");
            xml.push_str("  </event>\n");
        }
    }

    // 3e. Optional Live Verification Event
    if let Some(outcome) = inp.live_verify_outcome {
        xml.push_str("  <event>\n");
        xml.push_str("    <eventIdentifier>\n");
        xml.push_str("      <eventIdentifierType>local</eventIdentifierType>\n");
        xml.push_str("      <eventIdentifierValue>event:fixity-and-signature-validation</eventIdentifierValue>\n");
        xml.push_str("    </eventIdentifier>\n");
        xml.push_str("    <eventType>fixity check</eventType>\n");
        xml.push_str(&format!(
            "    <eventDateTime>{}</eventDateTime>\n",
            xml_escape(inp.generated_utc)
        ));
        xml.push_str("    <eventDetailInformation>\n");
        xml.push_str("      <eventDetail>Live cryptographic verification of payload manifests, tagmanifests, SHA3-512 Merkle tree, NIST PQC signatures/custody chain, and RFC 3161 timestamps</eventDetail>\n");
        xml.push_str("    </eventDetailInformation>\n");
        xml.push_str("    <eventOutcomeInformation>\n");
        xml.push_str(&format!(
            "      <eventOutcome>{}</eventOutcome>\n",
            xml_escape(outcome)
        ));
        xml.push_str("    </eventOutcomeInformation>\n");
        xml.push_str("    <linkingAgentIdentifier>\n");
        xml.push_str("      <linkingAgentIdentifierType>software</linkingAgentIdentifierType>\n");
        xml.push_str(&format!(
            "      <linkingAgentIdentifierValue>{}</linkingAgentIdentifierValue>\n",
            xml_escape(&sw_agent_id)
        ));
        xml.push_str("    </linkingAgentIdentifier>\n");
        xml.push_str("    <linkingObjectIdentifier>\n");
        xml.push_str("      <linkingObjectIdentifierType>local-bag</linkingObjectIdentifierType>\n");
        xml.push_str(&format!(
            "      <linkingObjectIdentifierValue>{}</linkingObjectIdentifierValue>\n",
            xml_escape(&rep_id)
        ));
        xml.push_str("    </linkingObjectIdentifier>\n");
        xml.push_str("  </event>\n");
    }

    // 4. Agents
    xml.push('\n');
    xml.push_str("  <agent>\n");
    xml.push_str("    <agentIdentifier>\n");
    xml.push_str("      <agentIdentifierType>software</agentIdentifierType>\n");
    xml.push_str(&format!(
        "      <agentIdentifierValue>{}</agentIdentifierValue>\n",
        xml_escape(&sw_agent_id)
    ));
    xml.push_str("    </agentIdentifier>\n");
    xml.push_str(&format!(
        "    <agentName>{}</agentName>\n",
        xml_escape(inp.software_agent)
    ));
    xml.push_str("    <agentType>software</agentType>\n");
    xml.push_str("  </agent>\n");

    for (aid, name, atype, note) in extra_agents {
        xml.push_str("  <agent>\n");
        xml.push_str("    <agentIdentifier>\n");
        xml.push_str("      <agentIdentifierType>local</agentIdentifierType>\n");
        xml.push_str(&format!(
            "      <agentIdentifierValue>{}</agentIdentifierValue>\n",
            xml_escape(&aid)
        ));
        xml.push_str("    </agentIdentifier>\n");
        xml.push_str(&format!("    <agentName>{}</agentName>\n", xml_escape(&name)));
        xml.push_str(&format!("    <agentType>{}</agentType>\n", xml_escape(&atype)));
        xml.push_str(&format!("    <agentNote>{}</agentNote>\n", xml_escape(&note)));
        xml.push_str("  </agent>\n");
    }

    xml.push_str("</premis>\n");
    xml
}
