import { useRef, useState } from 'react';
import {
  Plus,
  Upload,
  FileBadge2,
  Trash2,
  Download,
  Copy,
  Check,
  X,
  ShieldAlert,
  AlertTriangle,
  Eye,
  Globe,
} from 'lucide-react';
import { api, daysUntil, shortFP } from '../api';
import type { Certificate } from '../types';

interface CertificatesViewProps {
  certificates: Certificate[];
  onRefresh: () => void;
  openAddSignal: number;
}

export function CertificatesView({
  certificates,
  onRefresh,
  openAddSignal,
}: CertificatesViewProps) {
  const [showUpload, setShowUpload] = useState(false);
  const [lastSignal, setLastSignal] = useState(openAddSignal);
  const [inspectCert, setInspectCert] = useState<Certificate | null>(null);
  const [copiedId, setCopiedId] = useState('');

  if (openAddSignal !== lastSignal) {
    setLastSignal(openAddSignal);
    setShowUpload(true);
  }

  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [pemText, setPemText] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [targetTags, setTargetTags] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [dragOver, setDragOver] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const hasPrivateKeyWarning = pemText.toUpperCase().includes('PRIVATE KEY');

  function resetUpload() {
    setShowUpload(false);
    setName('');
    setDescription('');
    setPemText('');
    setSelectedFile(null);
    setTargetTags('');
    setEnabled(true);
    setError('');
  }

  function handleFilePicked(file: File) {
    setSelectedFile(file);
    setError('');
    if (!name) {
      setName(file.name.replace(/\.(pem|crt|cer|der)$/i, ''));
    }
    const reader = new FileReader();
    reader.onload = () => {
      const txt = typeof reader.result === 'string' ? reader.result : '';
      if (txt.includes('-----BEGIN')) {
        setPemText(txt);
      } else {
        setPemText('');
      }
    };
    reader.readAsText(file);
  }

  async function handleUploadSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (hasPrivateKeyWarning) {
      setError('Private key detected! Only upload public X.509 certificates (.crt / .pem / .der).');
      return;
    }
    if (!selectedFile && !pemText.trim()) {
      setError('Drop a certificate file or paste PEM text.');
      return;
    }

    setSubmitting(true);
    try {
      if (selectedFile && !pemText.trim()) {
        const fd = new FormData();
        fd.append('file', selectedFile);
        fd.append('name', name.trim());
        fd.append('description', description.trim());
        fd.append('target_tags', targetTags.trim());
        fd.append('enabled', String(enabled));
        await api.uploadCertificateFile(fd);
      } else {
        const tags = targetTags
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean);
        await api.uploadCertificatePEM({
          name: name.trim(),
          description: description.trim(),
          pem: pemText.trim(),
          enabled,
          target_tags: tags,
        });
      }
      resetUpload();
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to upload certificate');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleToggle(cert: Certificate) {
    await api.updateCertificate(cert.id, { enabled: !cert.enabled });
    onRefresh();
  }

  async function handleDelete(cert: Certificate) {
    if (
      !confirm(
        `Delete certificate "${cert.name}"?\n\nAll online endpoints will automatically uninstall it from their OS trust stores on the next sync cycle.`
      )
    ) {
      return;
    }
    await api.deleteCertificate(cert.id);
    if (inspectCert?.id === cert.id) setInspectCert(null);
    onRefresh();
  }

  function copyFP(id: string, text: string) {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(''), 1800);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-neutral-100 tracking-tight">
            Certificates
          </h2>
          <p className="text-sm text-slate-500 dark:text-neutral-400 mt-0.5">
            Public root CAs and self-signed certificates distributed in Ed25519-signed manifests.
          </p>
        </div>
        <button
          onClick={() => setShowUpload(true)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-sm font-medium shadow-2xs transition cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          Add Certificate
        </button>
      </div>

      {certificates.length === 0 ? (
        <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200/80 dark:border-neutral-800 p-12 text-center shadow-2xs">
          <FileBadge2 className="w-9 h-9 text-slate-300 dark:text-neutral-600 mx-auto mb-3" />
          <p className="text-sm font-medium text-slate-700 dark:text-neutral-200">
            No certificates configured yet
          </p>
          <p className="text-xs text-slate-400 dark:text-neutral-500 mt-1 max-w-md mx-auto">
            Upload your internal Root CA or self-signed certificates (.pem, .crt, .der). Private keys are strictly rejected.
          </p>
          <button
            onClick={() => setShowUpload(true)}
            className="mt-4 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white text-white dark:text-neutral-950 text-xs font-medium cursor-pointer"
          >
            Upload First Certificate
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {certificates.map((cert) => {
            const days = daysUntil(cert.not_after);
            return (
              <div
                key={cert.id}
                className={`bg-white dark:bg-neutral-900 rounded-2xl border p-5 shadow-2xs transition flex flex-col justify-between gap-4 ${
                  cert.enabled
                    ? 'border-slate-200/80 dark:border-neutral-800'
                    : 'border-slate-200/60 dark:border-neutral-800/60 opacity-65'
                }`}
              >
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-sm font-semibold text-slate-900 dark:text-neutral-100 truncate">
                          {cert.name}
                        </h3>
                        <span
                          className={`px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wider ${
                            cert.is_ca
                              ? 'bg-indigo-50 dark:bg-neutral-800 text-indigo-700 dark:text-neutral-100'
                              : 'bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-400'
                          }`}
                        >
                          {cert.is_ca ? 'Root / CA' : 'Self-Signed Leaf'}
                        </span>
                      </div>
                      <p className="text-xs text-slate-500 dark:text-neutral-400 mt-0.5 truncate" title={cert.subject}>
                        {cert.subject}
                      </p>
                    </div>

                    <button
                      onClick={() => handleToggle(cert)}
                      title={cert.enabled ? 'Disable distribution' : 'Enable distribution'}
                      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition cursor-pointer ${
                        cert.enabled ? 'bg-indigo-600 dark:bg-neutral-200' : 'bg-slate-200 dark:bg-neutral-700'
                      }`}
                    >
                      <span
                        className={`inline-block h-3.5 w-3.5 transform rounded-full shadow transition ${
                          cert.enabled
                            ? 'translate-x-4.5 bg-white dark:bg-neutral-900'
                            : 'translate-x-1 bg-white dark:bg-neutral-300'
                        }`}
                      />
                    </button>
                  </div>

                  {cert.description && (
                    <p className="text-xs text-slate-500 dark:text-neutral-400 line-clamp-2">
                      {cert.description}
                    </p>
                  )}

                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    {cert.expired ? (
                      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-500/30 font-medium">
                        <AlertTriangle className="w-3 h-3" />
                        Expired
                      </span>
                    ) : cert.expiring_soon ? (
                      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-200 dark:border-amber-500/30 font-medium">
                        <AlertTriangle className="w-3 h-3" />
                        Expires in {days}d
                      </span>
                    ) : (
                      <span className="px-2.5 py-0.5 rounded-full bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30 font-medium">
                        Valid · {days}d left
                      </span>
                    )}

                    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-slate-100 dark:bg-neutral-800 text-slate-600 dark:text-neutral-300 font-medium">
                      <Globe className="w-3 h-3" />
                      {cert.target_tags.length === 0
                        ? 'All endpoints'
                        : cert.target_tags.join(', ')}
                    </span>
                  </div>

                  <div className="flex items-center justify-between px-3 py-2 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800 text-[11px]">
                    <span className="font-mono text-slate-600 dark:text-neutral-300 truncate">
                      SHA-256: {shortFP(cert.sha256, 24)}
                    </span>
                    <button
                      onClick={() => copyFP(cert.id, cert.sha256)}
                      className="text-slate-400 hover:text-slate-700 dark:hover:text-neutral-200 ml-2 cursor-pointer"
                      title="Copy full SHA-256"
                    >
                      {copiedId === cert.id ? (
                        <Check className="w-3.5 h-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-slate-100 dark:border-neutral-800 text-xs">
                  <button
                    onClick={() => setInspectCert(cert)}
                    className="inline-flex items-center gap-1 font-medium text-indigo-600 dark:text-neutral-300 hover:text-indigo-800 dark:hover:text-white cursor-pointer"
                  >
                    <Eye className="w-3.5 h-3.5" />
                    Inspect X.509
                  </button>
                  <div className="flex items-center gap-2">
                    <a
                      href={`/api/v1/certificates/${encodeURIComponent(cert.id)}/download`}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-neutral-200 hover:bg-slate-100 dark:hover:bg-neutral-800 transition"
                      title="Download PEM (.crt)"
                    >
                      <Download className="w-4 h-4" />
                    </a>
                    <button
                      onClick={() => handleDelete(cert)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15 transition cursor-pointer"
                      title="Delete & revoke from endpoints"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Upload Certificate Modal */}
      {showUpload && (
        <div className="fixed inset-0 z-50 bg-black/50 dark:bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200 dark:border-neutral-800 shadow-xl w-full max-w-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100">
                Add Trusted Certificate
              </h3>
              <button
                onClick={resetUpload}
                className="p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-neutral-200 hover:bg-slate-100 dark:hover:bg-neutral-800 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleUploadSubmit} className="p-6 space-y-4 max-h-[82vh] overflow-y-auto">
              {error && (
                <div className="flex items-start gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs">
                  <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              {hasPrivateKeyWarning && (
                <div className="flex items-start gap-2 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/15 border border-rose-300 dark:border-rose-500/40 text-rose-800 dark:text-rose-200 text-xs font-medium">
                  <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" />
                  <span>
                    Private key block detected! Never upload private keys—only distribute the public certificate.
                  </span>
                </div>
              )}

              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOver(true);
                }}
                onDragLeave={() => setDragOver(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragOver(false);
                  const f = e.dataTransfer.files?.[0];
                  if (f) handleFilePicked(f);
                }}
                onClick={() => fileInputRef.current?.click()}
                className={`rounded-2xl border-2 border-dashed p-5 text-center transition cursor-pointer ${
                  dragOver
                    ? 'border-indigo-500 bg-indigo-50/50 dark:bg-neutral-800/80'
                    : 'border-slate-200 dark:border-neutral-700 hover:border-indigo-300 dark:hover:border-neutral-500 bg-slate-50/60 dark:bg-neutral-800/40'
                }`}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pem,.crt,.cer,.der"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) handleFilePicked(f);
                  }}
                />
                <Upload className="w-6 h-6 text-slate-400 mx-auto mb-2" />
                <p className="text-xs font-medium text-slate-700 dark:text-neutral-200">
                  {selectedFile ? selectedFile.name : 'Drop .crt, .pem, .cer, or .der file here, or click to browse'}
                </p>
                <p className="text-[11px] text-slate-400 dark:text-neutral-500 mt-0.5">
                  Public X.509 certificate only
                </p>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                  Or paste PEM certificate
                </label>
                <textarea
                  rows={4}
                  value={pemText}
                  onChange={(e) => setPemText(e.target.value)}
                  placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
                  className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 p-3 text-xs font-mono text-slate-900 dark:text-neutral-100 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none focus:ring-2 focus:ring-indigo-100 dark:focus:ring-neutral-700/50"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                    Friendly Name
                  </label>
                  <input
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Auto-filled from CN if blank"
                    className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3 py-2 text-sm text-slate-900 dark:text-neutral-100 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                    Target Tags (blank = all endpoints)
                  </label>
                  <input
                    type="text"
                    value={targetTags}
                    onChange={(e) => setTargetTags(e.target.value)}
                    placeholder="All endpoints"
                    className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3 py-2 text-sm text-slate-900 dark:text-neutral-100 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-neutral-300 mb-1">
                  Description (optional)
                </label>
                <input
                  type="text"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="e.g. Homelab Internal Root CA for *.home.arpa"
                  className="w-full rounded-xl border border-slate-200 dark:border-neutral-700 bg-white dark:bg-neutral-800/70 px-3 py-2 text-sm text-slate-900 dark:text-neutral-100 focus:border-indigo-500 dark:focus:border-neutral-500 focus:outline-none"
                />
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-neutral-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="rounded border-slate-300 dark:border-neutral-600 text-indigo-600 dark:accent-neutral-300 focus:ring-indigo-500 dark:focus:ring-neutral-500"
                />
                Distribute immediately to matching endpoints
              </label>

              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={resetUpload}
                  className="px-4 py-2 rounded-xl border border-slate-200 dark:border-neutral-700 text-sm text-slate-600 dark:text-neutral-300 hover:bg-slate-50 dark:hover:bg-neutral-800 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting || hasPrivateKeyWarning}
                  className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-700 dark:bg-neutral-100 dark:hover:bg-white disabled:opacity-50 text-white dark:text-neutral-950 text-sm font-medium cursor-pointer"
                >
                  {submitting ? 'Validating & Saving...' : 'Add Certificate'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* X.509 Details Inspector Modal */}
      {inspectCert && (
        <div
          className="fixed inset-0 z-50 bg-black/50 dark:bg-black/70 backdrop-blur-xs flex items-center justify-center p-4"
          onClick={() => setInspectCert(null)}
        >
          <div
            className="bg-white dark:bg-neutral-900 rounded-2xl border border-slate-200 dark:border-neutral-800 shadow-xl w-full max-w-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-6 py-4 border-b border-slate-100 dark:border-neutral-800 flex items-center justify-between">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-neutral-100">
                  {inspectCert.name}
                </h3>
                <p className="text-xs text-slate-400 dark:text-neutral-500">
                  X.509 Certificate Metadata
                </p>
              </div>
              <button
                onClick={() => setInspectCert(null)}
                className="p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-neutral-200 hover:bg-slate-100 dark:hover:bg-neutral-800 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-6 space-y-4 max-h-[80vh] overflow-y-auto text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <MetaField label="Subject" value={inspectCert.subject} />
                <MetaField label="Issuer" value={inspectCert.issuer} />
                <MetaField label="Valid From" value={new Date(inspectCert.not_before).toUTCString()} />
                <MetaField label="Valid Until" value={new Date(inspectCert.not_after).toUTCString()} />
                <MetaField label="Serial (Hex)" value={inspectCert.serial} mono />
                <MetaField
                  label="Type / Algorithm"
                  value={`${inspectCert.is_ca ? 'CA Certificate' : 'End-Entity / Self-Signed'} · ${inspectCert.key_algo}`}
                />
              </div>
              <MetaField label="SHA-256 Fingerprint" value={inspectCert.sha256} mono />
              <MetaField label="SHA-1 Thumbprint" value={inspectCert.sha1} mono />
              {(inspectCert.dns_names.length > 0 || inspectCert.ip_addresses.length > 0) && (
                <MetaField
                  label="Subject Alternative Names (SANs)"
                  value={[...inspectCert.dns_names, ...inspectCert.ip_addresses].join(', ')}
                  mono
                />
              )}
              <div>
                <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400 dark:text-neutral-500 mb-1.5">
                  Canonical PEM
                </div>
                <pre className="p-3.5 rounded-xl bg-neutral-900 dark:bg-neutral-950 border border-neutral-800 text-slate-200 font-mono text-[11px] overflow-x-auto max-h-48">
                  {inspectCert.pem}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function MetaField({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="p-3 rounded-xl bg-slate-50 dark:bg-neutral-800/60 border border-slate-100 dark:border-neutral-800">
      <div className="text-[11px] text-slate-400 dark:text-neutral-500">{label}</div>
      <div
        className={`text-slate-800 dark:text-neutral-200 mt-0.5 break-all ${
          mono ? 'font-mono text-[11px]' : 'font-medium'
        }`}
      >
        {value || '—'}
      </div>
    </div>
  );
}
