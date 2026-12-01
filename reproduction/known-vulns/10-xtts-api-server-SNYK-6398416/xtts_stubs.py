"""STUBS (not xtts-api-server code) for the ML stack that cannot be built here
(coqui TTS 0.21.3 -> torch/torchaudio/transformers, pyaudio).  Only model-related
modules are replaced; xtts_api_server/server.py (FastAPI app incl. the vulnerable
GET /sample/{file_name:path} handler) is the real, unmodified 0.8.4 code (+ anota.patch).
"""
import os, sys, types


class TTSWrapper:  # stands in for xtts_api_server.tts_funcs.TTSWrapper
    def __init__(self, output_folder="./output", speaker_folder="./speakers",
                 model_folder="./xtts_folder", lowvram=False, model_source="local",
                 model_version="2.0.2", device="cuda", deepspeed=False,
                 enable_cache_results=True):
        self.output_folder, self.speaker_folder = output_folder, speaker_folder
        self.model_folder, self.model_source = model_folder, model_source
        self.model_version, self.device = model_version, device
        self.tts_settings, self.stream_chunk_size = {}, 100
        for d in (output_folder, speaker_folder, model_folder):   # as create_directories()
            os.makedirs(d, exist_ok=True)

    def check_model_version_old_format(self, v):
        return v

    def load_model(self):
        pass

    def get_speakers(self):
        return [f[:-4] for f in os.listdir(self.speaker_folder) if f.endswith(".wav")]

    get_speakers_special = get_speakers

    def list_languages(self):
        return {}

    def set_speaker_folder(self, folder):
        self.speaker_folder = folder


def install():
    tf = types.ModuleType("xtts_api_server.tts_funcs")
    tf.TTSWrapper = TTSWrapper
    tf.supported_languages = {"en": "English"}
    tf.InvalidSettingsError = type("InvalidSettingsError", (Exception,), {})
    rt = types.ModuleType("xtts_api_server.RealtimeTTS")
    rt.TextToAudioStream = rt.CoquiEngine = object
    tts, tts_api = types.ModuleType("TTS"), types.ModuleType("TTS.api")
    tts_api.TTS = object
    sys.modules.update({"xtts_api_server.tts_funcs": tf, "xtts_api_server.RealtimeTTS": rt,
                        "TTS": tts, "TTS.api": tts_api})
