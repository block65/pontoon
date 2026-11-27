# sftp-probe probe for Ruby's net-ssh and net-sftp:
#   ruby net-ssh-probe.rb name
#   ruby net-ssh-probe.rb put|exec|shell HOST PORT USER [ARG...]
# Prints the one-line JSON report sftp-probe reads, and exits 0 only when
# the action succeeded.
require 'json'
require 'logger'
require 'stringio'
require 'digest'
require 'base64'
require 'net/ssh'
require 'net/sftp'

probe = "net-ssh-#{Net::SSH::Version::STRING}"
if ARGV[0] == 'name'
  puts probe
  exit 0
end
action, host, port, user, arg1, arg2 = ARGV
arity = { 'put' => 6, 'exec' => 5, 'shell' => 4 }[action]
if arity.nil? || ARGV.length != arity
  warn 'usage: put HOST PORT USER LOCAL REMOTE | exec HOST PORT USER COMMAND | shell HOST PORT USER'
  exit 2
end
# SFTP_PROBE_KEY names a key in OpenSSH's format to sign in with alone.
key_path = ENV['SFTP_PROBE_KEY'].to_s
password = ENV['SFTP_PROBE_PASSWORD']
if key_path.empty? && password.nil?
  warn 'set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY'
  exit 2
end

report = {
  probe: probe, client: 'net-ssh', version: Net::SSH::Version::STRING, action: action,
  host: host, port: port.to_i, user: user, ok: false, stage: 'connect',
  kex: nil, host_key: nil, cipher: nil, mac: nil, fingerprint: nil,
  auth: key_path.empty? ? 'password' : 'publickey', key_alg: nil,
  exit_status: nil, stdout: nil, stderr: nil, error: nil, log: nil
}
log = StringIO.new
logger = Logger.new(log)
logger.level = Logger::DEBUG
tail = ->(text) { text.nil? || text.empty? ? nil : text[-4096..] || text }

# Every host key is accepted; its type and SHA-256 fingerprint are kept.
class AcceptAny
  attr_reader :key
  def verify(arguments)
    @key = arguments[:key]
    true
  end

  def verify_signature
    yield
  end
end
verifier = AcceptAny.new

def observe(session, verifier, report, log)
  text = log.string
  report[:stage] = 'handshake' if report[:stage] == 'connect' && text.include?('negotiating protocol version')
  if session
    algorithms = session.transport.algorithms
    report[:kex] = algorithms.kex
    report[:host_key] = algorithms.host_key
    report[:cipher] = algorithms.encryption_client
    report[:mac] = algorithms.hmac_client
    report[:stage] = 'auth' if report[:stage] != 'session' && report[:kex]
  elsif text.include?('negotiated:')
    report[:stage] = 'auth'
  end
  if verifier.key
    blob = verifier.key.to_blob
    report[:host_key] ||= verifier.key.ssh_type
    report[:fingerprint] = 'SHA256:' + Base64.strict_encode64(Digest::SHA256.digest(blob)).delete('=')
  end
end

session = nil
begin
  options = {
    port: port.to_i, non_interactive: true, timeout: 10,
    verify_host_key: verifier, logger: logger, verbose: :debug,
    keepalive: false, config: false, user_known_hosts_file: '/dev/null', global_known_hosts_file: '/dev/null'
  }
  if key_path.empty?
    options.merge!(password: password, auth_methods: %w[password keyboard-interactive],
                   number_of_password_prompts: 0)
  else
    # The key alone: no agent, no default identities.
    options.merge!(keys: [key_path], keys_only: true, use_agent: false, auth_methods: %w[publickey])
  end
  begin
    session = Net::SSH.start(host, user, options)
  rescue Net::SSH::AuthenticationFailed
    report[:stage] = 'auth'
    raise
  end
  observe(session, verifier, report, log)
  report[:stage] = 'session'
  case action
  when 'put'
    session.sftp.connect! { |sftp| sftp.upload!(arg1, arg2) }
    report[:ok] = true
  when 'exec', 'shell'
    out = +''
    err = +''
    accepted = nil
    session.open_channel do |channel|
      start = lambda do
        request = action == 'exec' ? channel.exec(arg1) { |_, ok| accepted = ok } : nil
        unless request
          channel.send_channel_request('shell') { |_, ok| accepted = ok; channel.send_data("exit\n") if ok }
        end
      end
      if action == 'shell'
        channel.request_pty(term: 'vt100') { |_, _ok| start.call }
      else
        start.call
      end
      channel.on_data { |_, data| out << data }
      channel.on_extended_data { |_, _, data| err << data }
      channel.on_request('exit-status') { |_, data| report[:exit_status] = data.read_long }
    end
    session.loop
    raise "the server refused the #{action} request" unless accepted
    report[:ok] = true
    report[:stdout] = tail.(out)
    report[:stderr] = tail.(err)
  end
  report[:stage] = 'done'
rescue Exception => e # rubocop:disable Lint/RescueException
  report[:error] = "#{e.class}: #{e.message}"
  observe(session, verifier, report, log) unless report[:kex]
  report[:stage] = 'auth' if e.is_a?(Net::SSH::AuthenticationFailed)
ensure
  begin
    session&.close
  rescue StandardError
    nil
  end
end
# Without a session, the algorithms come from the log's "negotiated:" list.
fields = log.string.scan(/^\* (\w+): (\S+)$/).to_h
if report[:kex].nil? || report[:cipher].nil?
  report[:kex] ||= fields['kex']
  report[:host_key] ||= fields['host_key']
  report[:cipher] ||= fields['encryption_client']
  report[:mac] ||= fields['hmac_client']
end
# The algorithm the key signed in with, which net-ssh picks from the
# server's server-sig-algs as OpenSSH does: the last it tried, which is the
# one that succeeded when it signed in.
unless key_path.empty?
  report[:key_alg] = log.string.scan(/trying publickey \(.*\) alg (\S+)/).flatten.last
end
report[:log] = tail.(log.string)
report.each { |k, v| report[k] = v.dup.force_encoding('UTF-8').scrub('?') if v.is_a?(String) }
puts JSON.generate(report)
exit(report[:ok] ? 0 : 1)
