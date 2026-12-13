"""Offline ONNX embeddings and nearest-topic scoring."""

import re


def normalize_vectors(vectors):
    import numpy as np

    norms = np.linalg.norm(vectors, axis=-1, keepdims=True)
    if not np.isfinite(vectors).all() or np.any(norms == 0):
        raise ValueError("The encoder returned invalid or empty embeddings")
    return vectors / norms


def estimate(topic_centroids, vector):
    import numpy as np

    topics, centroids = topic_centroids
    scores = centroids @ vector
    top, second = np.argsort(-scores, kind="stable")[:2]
    tied = np.isclose(scores[top], scores[second], rtol=0, atol=1e-12)
    return None if tied else topics[top], float(scores[top])


class TextEncoder:
    def __init__(self, directory, model_file, pooling="mean", max_length=256):
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
        self.tokenizer.enable_truncation(max_length=max_length)
        self.tokenizer.enable_padding(pad_id=self.tokenizer.token_to_id("[PAD]"))
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        ort.disable_telemetry_events()
        self.session = ort.InferenceSession(
            str(directory / model_file), sess_options=options, providers=["CPUExecutionProvider"],
        )
        self.input_names = {item.name for item in self.session.get_inputs()}
        self.pooling = pooling

    def embed(self, texts):
        import numpy as np

        embeddings = {}
        for offset in range(0, len(texts), 16):
            batch = texts[offset:offset + 16]
            cleaned = [re.sub(r"\[[^\]]*omitted\]", "", text[:4000]) for text in batch]
            encoded = self.tokenizer.encode_batch(cleaned)
            inputs = {
                "input_ids": np.array([item.ids for item in encoded], dtype=np.int64),
                "attention_mask": np.array([item.attention_mask for item in encoded], dtype=np.int64),
                "token_type_ids": np.array([item.type_ids for item in encoded], dtype=np.int64),
            }
            hidden = self.session.run(
                ["last_hidden_state"], {name: inputs[name] for name in self.input_names},
            )[0]
            if self.pooling == "cls":
                pooled = hidden[:, 0]
            else:
                mask = inputs["attention_mask"][..., None]
                pooled = (hidden * mask).sum(axis=1) / mask.sum(axis=1)
            embeddings.update(zip(batch, normalize_vectors(pooled), strict=True))
        return embeddings
