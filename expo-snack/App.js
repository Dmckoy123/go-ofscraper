import React, { useState } from 'react';
import {
  ActivityIndicator,
  Image,
  KeyboardAvoidingView,
  Platform,
  Pressable,
  SafeAreaView,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { useVideoPlayer, VideoView } from 'expo-video';

// Allow only HTTPS with an explicit port and a plain IPv4 address or DNS
// hostname. Never enter a token unless you trust the URL and its operator.
function localEndpoint(value) {
  const match = value.trim().match(/^https:\/\/([a-zA-Z0-9.-]+):(\d{1,5})\/?$/);
  if (!match || Number(match[2]) < 1 || Number(match[2]) > 65535) return null;
  const host = match[1].toLowerCase();
  if (host.length > 253 || host.split('.').some((part) => !part || part.length > 63 || part.startsWith('-') || part.endsWith('-'))) return null;
  if (/^[0-9.]+$/.test(host)) {
    const octets = host.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => n > 255)) return null;
    const [a, b] = octets;
    if (!(a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a === 127)) return null;
  }
  return `https://${host}:${Number(match[2])}`;
}

// expo-video must be added to the Snack's dependencies.
function ChatVideo({ url }) {
  const player = useVideoPlayer(url, (p) => { p.loop = false; });
  return <VideoView player={player} style={{ width: '100%', height: 260 }} nativeControls />;
}

export default function App() {
  const [endpoint, setEndpoint] = useState('');
  const [token, setToken] = useState('');
  const [status, setStatus] = useState(null);
  const [profile, setProfile] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [chatId, setChatId] = useState('');
  const [chat, setChat] = useState(null);

  async function request(path, method, payload) {
    const base = localEndpoint(endpoint);
    if (!base) throw new Error('Enter an HTTPS address using the exact trusted address and port printed by your local server.');
    const secret = token.trim();
    if (!secret) throw new Error('Enter the one-time access token printed by your local server.');
    let response;
    try {
      response = await fetch(base + path, {
        method,
        headers: { Authorization: `Bearer ${secret}`, ...(payload ? { 'Content-Type': 'application/json' } : {}) },
        body: payload ? JSON.stringify(payload) : undefined,
        credentials: 'omit',
        redirect: 'error',
      });
    } catch (_) {
      throw new Error('Cannot reach the local server. Check its address, trusted TLS certificate, network, and (for web) allowed origin and browser local-network permissions.');
    }
    if (response.status === 401) throw new Error('Access token rejected. Restarting the server generates a new token.');
    let body;
    try { body = await response.json(); } catch (_) { throw new Error(`Local server returned HTTP ${response.status}.`); }
    if (!response.ok) throw new Error(typeof body.error === 'string' ? body.error : `Local server returned HTTP ${response.status}.`);
    return body;
  }

  async function connect() {
    setBusy(true); setError(''); setStatus(null); setProfile(null);
    try { setStatus(await request('/api/status', 'GET')); }
    catch (err) { setError(err.message || 'Connection failed.'); }
    finally { setBusy(false); }
  }

  async function check() {
    setBusy(true); setError(''); setProfile(null);
    try { setProfile(await request('/api/check', 'POST')); }
    catch (err) { setError(err.message || 'Account check failed.'); }
    finally { setBusy(false); }
  }

  async function loadChat(older) {
    const id = chatId.trim();
    if (!/^[1-9][0-9]{0,19}$/.test(id)) { setError('Enter the other account’s numeric ID.'); return; }
    setBusy(true); setError('');
    try {
      const page = await request('/api/chat', 'POST', { chat_id: id, before_id: older && chat ? chat.next_id || '' : '' });
      setChat((previous) => older && previous ? { ...page, messages: [...previous.messages, ...page.messages] } : page);
    } catch (err) { setError(err.message || 'Chat request failed.'); }
    finally { setBusy(false); }
  }

  function disconnect() {
    setToken(''); setStatus(null); setProfile(null); setChat(null); setChatId(''); setError('');
  }

  return (
    <SafeAreaView style={styles.screen}>
      <KeyboardAvoidingView behavior={Platform.OS === 'ios' ? 'padding' : undefined} style={styles.screen}>
        <ScrollView contentContainerStyle={styles.container} keyboardShouldPersistTaps="handled">
          <Text style={styles.eyebrow}>LOCAL DIAGNOSTICS</Text>
          <Text style={styles.title}>Account connection</Text>
          <Text style={styles.subtitle}>Connect Expo to the diagnostic server on your computer. The account check contacts OnlyFans; it is not a paywall test.</Text>

          <View style={styles.card}>
            <Text style={styles.label}>Computer address</Text>
            <TextInput accessibilityLabel="Computer address" style={styles.input} value={endpoint}
              onChangeText={(v) => { setEndpoint(v); setStatus(null); setProfile(null); }}
              placeholder="https://192.168.1.10:8443" placeholderTextColor="#8994a5"
              autoCapitalize="none" autoCorrect={false} keyboardType="url" editable={!busy} />
            <Text style={styles.hint}>Use the exact HTTPS address printed by your server. Only enter your token if you trust that address. On a phone, 127.0.0.1 points to the phone.</Text>
            <Text style={styles.label}>One-time access token</Text>
            <TextInput accessibilityLabel="One-time access token" style={styles.input} value={token}
              onChangeText={(v) => { setToken(v); setStatus(null); setProfile(null); }}
              placeholder="Paste the server token" placeholderTextColor="#8994a5"
              autoCapitalize="none" autoCorrect={false} secureTextEntry editable={!busy} />
            <Text style={styles.hint}>Enter the token only into an app you trust. It stays in memory, but Snack’s code can see it. Never put it in Snack source or share it.</Text>
            <Pressable accessibilityRole="button" onPress={connect} disabled={busy} style={[styles.button, busy && styles.disabled]}>
              <Text style={styles.buttonText}>Connect to local server</Text>
            </Pressable>
          </View>

          {busy ? <ActivityIndicator accessibilityLabel="Working" color="#5b50db" /> : null}
          {error ? <View style={styles.errorBox}><Text accessibilityRole="alert" style={styles.errorText}>{error}</Text></View> : null}
          {status ? (
            <View style={styles.card}>
              <Text style={styles.sectionTitle}>Server connected</Text>
              <Text style={styles.status}>Authentication file: {status.auth_loaded ? 'loaded' : 'not loaded'}</Text>
              <Text style={styles.status}>Local signing rules: {status.rules_loaded ? 'loaded' : 'not loaded'}</Text>
              <Text style={styles.status}>Account ID vs auth_id cookie: {status.auth_id_matches === true ? 'matches' : status.auth_id_matches === false ? 'does not match' : 'not available to compare'}</Text>
              <Pressable accessibilityRole="button" onPress={check} disabled={busy || !status.auth_loaded} style={[styles.button, (busy || !status.auth_loaded) && styles.disabled]}>
                <Text style={styles.buttonText}>Check OnlyFans account</Text>
              </Pressable>
              <Pressable accessibilityRole="button" onPress={disconnect} disabled={busy} style={styles.secondary}><Text style={styles.secondaryText}>Disconnect and clear token</Text></Pressable>
            </View>
          ) : null}
          {status && status.auth_loaded ? (
            <View style={styles.card}>
              <Text style={styles.sectionTitle}>Test conversation</Text>
              <Text style={styles.hint}>Use the other account's numeric ID. Media URLs are sensitive and load directly from the CDN.</Text>
              <TextInput accessibilityLabel="Other account ID" style={styles.input} value={chatId} onChangeText={(v) => { setChatId(v); setChat(null); }} keyboardType="number-pad" placeholder="Other account ID" editable={!busy} />
              <Pressable accessibilityRole="button" onPress={() => loadChat(false)} disabled={busy} style={styles.button}><Text style={styles.buttonText}>Load messages</Text></Pressable>
              {chat && chat.messages.length === 0 ? <Text>No messages in this page.</Text> : null}
              {chat && chat.messages.map((msg) => (
                <View key={msg.id} style={styles.card}>
                  <Text style={styles.label}>Message {msg.id}{msg.created_at ? ` · ${msg.created_at}` : ''}</Text>
                  {msg.text ? <Text>{msg.text}</Text> : null}
                  {msg.media.map((media, i) => media.state !== 'available' ? <Text key={`${media.id}-${i}`}>{media.type}: {media.state}</Text> : media.type === 'photo' ? <Image key={`${media.id}-${i}`} source={{ uri: media.url }} style={{ width: '100%', height: 260 }} resizeMode="contain" /> : <ChatVideo key={`${media.id}-${i}`} url={media.url} />)}
                </View>
              ))}
              {chat && chat.has_more && chat.next_id ? <Pressable accessibilityRole="button" onPress={() => loadChat(true)} disabled={busy} style={styles.secondary}><Text style={styles.secondaryText}>Load older messages</Text></Pressable> : null}
            </View>
          ) : null}
          {profile ? (
            <View style={styles.card}>
              <Text style={styles.sectionTitle}>Account response</Text>
              <Text style={styles.status}>Username: {profile.username || 'not provided'}</Text>
              <Text style={styles.status}>Name: {profile.name || 'not provided'}</Text>
              <Text style={styles.status}>ID: {profile.id || 'not provided'}</Text>
            </View>
          ) : null}
          <Text style={styles.footer}>Only test accounts and content you are authorized to access. The scraper and DRM features are not implemented in this Snack.</Text>
        </ScrollView>
      </KeyboardAvoidingView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1, backgroundColor: '#f5f6fa' },
  container: { width: '100%', maxWidth: 640, alignSelf: 'center', padding: 24, paddingBottom: 48, gap: 16 },
  eyebrow: { color: '#5b50db', fontSize: 12, letterSpacing: 1.5, fontWeight: '700', marginTop: 16 },
  title: { color: '#192132', fontSize: 30, fontWeight: '700' },
  subtitle: { color: '#596477', fontSize: 15, lineHeight: 22 },
  card: { backgroundColor: '#fff', borderRadius: 16, padding: 20, gap: 10, borderWidth: 1, borderColor: '#e3e6ee' },
  label: { color: '#273246', fontWeight: '700', fontSize: 14 },
  input: { minHeight: 48, borderWidth: 1, borderColor: '#cfd5e1', borderRadius: 10, paddingHorizontal: 12, color: '#192132', backgroundColor: '#fff', fontSize: 15 },
  hint: { color: '#687486', fontSize: 12, lineHeight: 18, marginBottom: 6 },
  button: { backgroundColor: '#5b50db', borderRadius: 10, padding: 14, alignItems: 'center', marginTop: 4 },
  buttonText: { color: '#fff', fontWeight: '700', fontSize: 14 },
  disabled: { opacity: 0.5 },
  sectionTitle: { fontSize: 18, fontWeight: '700', color: '#192132', marginBottom: 4 },
  status: { color: '#4e5a6d', fontSize: 14, lineHeight: 21 },
  secondary: { padding: 10, alignItems: 'center' },
  secondaryText: { color: '#5b50db', fontWeight: '700' },
  errorBox: { borderRadius: 12, backgroundColor: '#fff1f0', padding: 14 },
  errorText: { color: '#9a302b', lineHeight: 20 },
  footer: { color: '#687486', fontSize: 12, lineHeight: 18 },
});
