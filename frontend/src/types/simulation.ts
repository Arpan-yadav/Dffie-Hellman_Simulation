export type ParameterPreset = 'educational' | 'medium' | 'rfc3526' | 'custom';
export type TamperMode = null | 'public_key' | 'signature' | 'wrong_key';
export type DashboardTab = 'normal' | 'mitm' | 'authenticated' | 'comparison';

export interface SimulationRequest {
  preset: ParameterPreset;
  custom_p?: number | null;
  custom_g?: number | null;
  randomize: boolean;
  alice_private: number | null;
  bob_private: number | null;
  eve_private_for_alice: number | null;
  eve_private_for_bob: number | null;
  original_message: string;
  modified_message: string;
  tamper_mode: TamperMode;
}

export interface NormalDHData {
  alice_private: string | null;
  bob_private: string | null;
  alice_public: string | null;
  bob_public: string | null;
  alice_shared_secret: string | null;
  bob_shared_secret: string | null;
  success: boolean;
  verified_match: boolean;
  transcript: string[];
}

export interface MITMData {
  alice_public: string | null;
  bob_public: string | null;
  eve_public_for_alice: string | null;
  eve_public_for_bob: string | null;
  alice_eve_secret: string | null;
  eve_alice_secret: string | null;
  bob_eve_secret: string | null;
  eve_bob_secret: string | null;
  original_message: string;
  intercepted_message: string;
  modified_message: string;
  bob_received_message: string;
  alice_ciphertext_hex: string;
  forged_ciphertext_hex: string;
  attack_successful: boolean;
  transcript: string[];
}

export interface AuthenticatedDHData {
  alice_public: string | null;
  bob_public: string | null;
  alice_signature_valid: boolean;
  bob_signature_valid: boolean;
  tamper_detected: boolean;
  tamper_mode: string | null;
  alice_shared_secret: string | null;
  bob_shared_secret: string | null;
  secure_message_sent: string | null;
  secure_message_received: string | null;
  alice_payload_hash: string;
  bob_payload_hash: string | null;
  success: boolean;
  transcript: string[];
}

export interface ComparisonRow {
  Aspect: string;
  'Normal DH': string;
  'MITM Attack on DH': string;
  'Authenticated DH (RSA-PSS + SHA-256)': string;
}

export interface SimulationResponse {
  parameters: {
    preset: ParameterPreset;
    p: string | null;
    g: string;
    bit_length: number;
  };
  normal: NormalDHData;
  mitm: MITMData;
  authenticated: AuthenticatedDHData;
  comparison: ComparisonRow[];
}
