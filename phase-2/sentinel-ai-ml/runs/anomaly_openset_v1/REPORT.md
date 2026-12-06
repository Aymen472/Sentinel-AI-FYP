# Anomaly layer + open-set fusion v1 (research only)

Status: **RESEARCH ONLY - not deployed; v4, v5 and Phase 4 untouched**. Generated 2026-12-06T19:24:19.569174+00:00.

Supervised path = v5 LODO fold model (re-fitted with v5's exact code). Anomaly detectors are trained on benign rows only. Fusion: alert if supervised fires OR anomaly score exceeds a threshold set on benign validation rows of the training days. 'Anomaly-only TP' = attack rows caught only via the 'unknown suspicious' route. P@1% = precision if attacks were 1% of traffic. Primary configuration (pre-registered): {'normalisation': 'perday', 'detector': 'iforest', 'budget': 0.01}.

## Supervised v5 reproduction check

| Fold | Threshold (this run) | Threshold (v5 run) | Reproduced |
|---|---:|---:|---|
| monday | 0.000121718 | 0.000121718 | True |
| tuesday | 0.000135443 | 0.000135443 | True |
| wednesday | 0.000109902 | 0.000109902 | True |
| thursday | 4.09983e-05 | 4.09983e-05 | True |
| friday | 9.85985e-05 | 9.85985e-05 | True |

## Normalisation `perday`, anomaly budget 1% (primary normalisation)

| Held-out | Unseen families | Path | Recall | Unseen recall | FPR | F1 | P@1% | Anomaly-only TP | Anomaly-only FP | Det. AUROC |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| monday (2017-07-03) | - | v5 alone | n/a | n/a | 3.84% | n/a | n/a | - | - | - |
| | | iforest alone | n/a | n/a | 1.17% | n/a | n/a | - | - | n/a |
| | | v5 + iforest | n/a | n/a | 4.75% | n/a | n/a | 0 | 3380 |  |
| | | knn alone | n/a | n/a | 2.95% | n/a | n/a | - | - | n/a |
| | | v5 + knn | n/a | n/a | 6.10% | n/a | n/a | 0 | 8396 |  |
| | | autoencoder alone | n/a | n/a | 1.56% | n/a | n/a | - | - | n/a |
| | | v5 + autoencoder | n/a | n/a | 5.03% | n/a | n/a | 0 | 4404 |  |
| | | mahalanobis alone | n/a | n/a | 1.82% | n/a | n/a | - | - | n/a |
| | | v5 + mahalanobis | n/a | n/a | 5.21% | n/a | n/a | 0 | 5068 |  |
| tuesday (2017-07-04) | FTP-Patator, SSH-Patator | v5 alone | 0.07% | 0.07% | 0.60% | 0.0011 | 0.12% | - | - | - |
| | | iforest alone | 0.00% | 0.00% | 0.81% | 0.0000 | 0.00% | - | - | 0.7394 |
| | | v5 + iforest | 0.07% | 0.07% | 1.40% | 0.0009 | 0.05% | 0 | 2515 |  |
| | | knn alone | 0.00% | 0.00% | 2.26% | 0.0000 | 0.00% | - | - | 0.8888 |
| | | v5 + knn | 0.07% | 0.07% | 2.61% | 0.0007 | 0.03% | 0 | 6336 |  |
| | | autoencoder alone | 0.00% | 0.00% | 1.79% | 0.0000 | 0.00% | - | - | 0.8231 |
| | | v5 + autoencoder | 0.07% | 0.07% | 2.15% | 0.0007 | 0.03% | 0 | 4887 |  |
| | | mahalanobis alone | 0.00% | 0.00% | 1.65% | 0.0000 | 0.00% | - | - | 0.8551 |
| | | v5 + mahalanobis | 0.07% | 0.07% | 2.22% | 0.0007 | 0.03% | 0 | 5087 |  |
| wednesday (2017-07-05) | DoS GoldenEye, DoS Hulk, DoS Slowhttptest, DoS Slowloris, Heartbleed | v5 alone | 49.88% | 49.88% | 1.91% | 0.6501 | 20.83% | - | - | - |
| | | iforest alone | 1.32% | 1.32% | 3.36% | 0.0245 | 0.39% | - | - | 0.1716 |
| | | v5 + iforest | 50.21% | 50.21% | 5.17% | 0.6283 | 8.94% | 567 | 10381 |  |
| | | knn alone | 8.15% | 8.15% | 10.36% | 0.1279 | 0.79% | - | - | 0.1298 |
| | | v5 + knn | 55.49% | 55.49% | 11.41% | 0.6280 | 4.68% | 9628 | 30288 |  |
| | | autoencoder alone | 1.67% | 1.67% | 3.85% | 0.0306 | 0.44% | - | - | 0.3869 |
| | | v5 + autoencoder | 50.49% | 50.49% | 5.30% | 0.6298 | 8.78% | 1056 | 10788 |  |
| | | mahalanobis alone | 5.89% | 5.89% | 6.71% | 0.0995 | 0.88% | - | - | 0.3234 |
| | | v5 + mahalanobis | 54.02% | 54.02% | 7.95% | 0.6400 | 6.42% | 7107 | 19273 |  |
| thursday (2017-07-06) | Infiltration, Infiltration - Portscan, Web Attack - Brute Force, Web Attack - SQL Injection, Web Attack - XSS | v5 alone | 51.69% | 51.69% | 13.12% | 0.5062 | 3.83% | - | - | - |
| | | iforest alone | 0.05% | 0.05% | 1.09% | 0.0010 | 0.05% | - | - | 0.8227 |
| | | v5 + iforest | 51.71% | 51.71% | 14.10% | 0.4967 | 3.57% | 10 | 2841 |  |
| | | knn alone | 98.86% | 98.86% | 7.21% | 0.8681 | 12.17% | - | - | 0.9594 |
| | | v5 + knn | 99.58% | 99.58% | 19.39% | 0.7183 | 4.93% | 34436 | 18071 |  |
| | | autoencoder alone | 99.43% | 99.43% | 26.01% | 0.6549 | 3.72% | - | - | 0.9865 |
| | | v5 + autoencoder | 99.88% | 99.88% | 30.87% | 0.6173 | 3.16% | 34647 | 51162 |  |
| | | mahalanobis alone | 99.92% | 99.92% | 35.64% | 0.5830 | 2.75% | - | - | 0.8953 |
| | | v5 + mahalanobis | 99.92% | 99.92% | 37.02% | 0.5738 | 2.65% | 34679 | 68898 |  |
| friday (2017-07-07) | Botnet, DDoS, Portscan | v5 alone | 29.64% | 29.64% | 16.89% | 0.3985 | 1.74% | - | - | - |
| | | iforest alone | 0.00% | 0.00% | 0.40% | 0.0000 | 0.00% | - | - | 0.2653 |
| | | v5 + iforest | 29.64% | 29.64% | 17.01% | 0.3982 | 1.73% | 0 | 351 |  |
| | | knn alone | 0.04% | 0.04% | 6.12% | 0.0008 | 0.01% | - | - | 0.4958 |
| | | v5 + knn | 29.66% | 29.66% | 21.56% | 0.3850 | 1.37% | 29 | 13467 |  |
| | | autoencoder alone | 1.05% | 1.05% | 96.61% | 0.0100 | 0.01% | - | - | 0.0074 |
| | | v5 + autoencoder | 29.76% | 29.76% | 96.80% | 0.2487 | 0.31% | 308 | 230570 |  |
| | | mahalanobis alone | 3.08% | 3.08% | 34.53% | 0.0433 | 0.09% | - | - | 0.2467 |
| | | v5 + mahalanobis | 30.40% | 30.40% | 34.60% | 0.3585 | 0.88% | 1915 | 51080 |  |
| Portmap (CICDDoS2019) | Portmap | v5 alone | 15.61% | 15.61% | 34.47% | 0.2679 | 0.46% | - | - | - |
| | | iforest alone | 0.11% | 0.11% | 23.82% | 0.0021 | 0.00% | - | - | 0.0024 |
| | | v5 + iforest | 15.68% | 15.68% | 46.39% | 0.2683 | 0.34% | 130 | 560 |  |
| | | knn alone | 20.23% | 20.23% | 100.00% | 0.3293 | 0.20% | - | - | 0.0117 |
| | | v5 + knn | 29.02% | 29.02% | 100.00% | 0.4408 | 0.29% | 23761 | 3078 |  |
| | | autoencoder alone | 20.89% | 20.89% | 100.00% | 0.3382 | 0.21% | - | - | 0.0112 |
| | | v5 + autoencoder | 29.22% | 29.22% | 100.00% | 0.4432 | 0.29% | 24123 | 3078 |  |
| | | mahalanobis alone | 20.83% | 20.83% | 100.00% | 0.3374 | 0.21% | - | - | 0.0072 |
| | | v5 + mahalanobis | 29.22% | 29.22% | 100.00% | 0.4432 | 0.29% | 24123 | 3078 |  |

## Normalisation `perday`, anomaly budget 2% (primary normalisation)

| Held-out | Unseen families | Path | Recall | Unseen recall | FPR | F1 | P@1% | Anomaly-only TP | Anomaly-only FP | Det. AUROC |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| monday (2017-07-03) | - | v5 alone | n/a | n/a | 3.84% | n/a | n/a | - | - | - |
| | | iforest alone | n/a | n/a | 2.49% | n/a | n/a | - | - | n/a |
| | | v5 + iforest | n/a | n/a | 5.96% | n/a | n/a | 0 | 7869 |  |
| | | knn alone | n/a | n/a | 5.60% | n/a | n/a | - | - | n/a |
| | | v5 + knn | n/a | n/a | 8.30% | n/a | n/a | 0 | 16576 |  |
| | | autoencoder alone | n/a | n/a | 1.84% | n/a | n/a | - | - | n/a |
| | | v5 + autoencoder | n/a | n/a | 5.27% | n/a | n/a | 0 | 5302 |  |
| | | mahalanobis alone | n/a | n/a | 2.37% | n/a | n/a | - | - | n/a |
| | | v5 + mahalanobis | n/a | n/a | 5.59% | n/a | n/a | 0 | 6497 |  |
| tuesday (2017-07-04) | FTP-Patator, SSH-Patator | v5 alone | 0.07% | 0.07% | 0.60% | 0.0011 | 0.12% | - | - | - |
| | | iforest alone | 0.00% | 0.00% | 3.03% | 0.0000 | 0.00% | - | - | 0.7394 |
| | | v5 + iforest | 0.07% | 0.07% | 3.58% | 0.0005 | 0.02% | 0 | 9392 |  |
| | | knn alone | 0.33% | 0.33% | 3.48% | 0.0026 | 0.10% | - | - | 0.8888 |
| | | v5 + knn | 0.40% | 0.40% | 3.80% | 0.0030 | 0.11% | 23 | 10071 |  |
| | | autoencoder alone | 0.00% | 0.00% | 2.26% | 0.0000 | 0.00% | - | - | 0.8231 |
| | | v5 + autoencoder | 0.07% | 0.07% | 2.59% | 0.0007 | 0.03% | 0 | 6265 |  |
| | | mahalanobis alone | 0.04% | 0.04% | 2.52% | 0.0004 | 0.02% | - | - | 0.8551 |
| | | v5 + mahalanobis | 0.12% | 0.12% | 2.85% | 0.0010 | 0.04% | 3 | 7081 |  |
| wednesday (2017-07-05) | DoS GoldenEye, DoS Hulk, DoS Slowhttptest, DoS Slowloris, Heartbleed | v5 alone | 49.88% | 49.88% | 1.91% | 0.6501 | 20.83% | - | - | - |
| | | iforest alone | 2.17% | 2.17% | 5.27% | 0.0388 | 0.41% | - | - | 0.1716 |
| | | v5 + iforest | 51.02% | 51.02% | 6.99% | 0.6222 | 6.87% | 1966 | 16190 |  |
| | | knn alone | 10.85% | 10.85% | 21.18% | 0.1445 | 0.51% | - | - | 0.1298 |
| | | v5 + knn | 58.13% | 58.13% | 22.05% | 0.5838 | 2.59% | 14162 | 64253 |  |
| | | autoencoder alone | 2.70% | 2.70% | 11.37% | 0.0436 | 0.24% | - | - | 0.3869 |
| | | v5 + autoencoder | 51.43% | 51.43% | 12.43% | 0.5894 | 4.01% | 2672 | 33541 |  |
| | | mahalanobis alone | 7.01% | 7.01% | 11.79% | 0.1088 | 0.60% | - | - | 0.3234 |
| | | v5 + mahalanobis | 54.95% | 54.95% | 12.84% | 0.6145 | 4.14% | 8702 | 34868 |  |
| thursday (2017-07-06) | Infiltration, Infiltration - Portscan, Web Attack - Brute Force, Web Attack - SQL Injection, Web Attack - XSS | v5 alone | 51.69% | 51.69% | 13.12% | 0.5062 | 3.83% | - | - | - |
| | | iforest alone | 0.73% | 0.73% | 3.50% | 0.0127 | 0.21% | - | - | 0.8227 |
| | | v5 + iforest | 51.97% | 51.97% | 15.98% | 0.4812 | 3.18% | 196 | 8243 |  |
| | | knn alone | 99.09% | 99.09% | 12.16% | 0.7997 | 7.61% | - | - | 0.9594 |
| | | v5 + knn | 99.71% | 99.71% | 23.56% | 0.6780 | 4.10% | 34524 | 30108 |  |
| | | autoencoder alone | 99.61% | 99.61% | 31.87% | 0.6086 | 3.06% | - | - | 0.9865 |
| | | v5 + autoencoder | 99.89% | 99.89% | 34.13% | 0.5934 | 2.87% | 34654 | 60552 |  |
| | | mahalanobis alone | 99.93% | 99.93% | 37.31% | 0.5719 | 2.63% | - | - | 0.8953 |
| | | v5 + mahalanobis | 99.93% | 99.93% | 37.65% | 0.5697 | 2.61% | 34685 | 70692 |  |
| friday (2017-07-07) | Botnet, DDoS, Portscan | v5 alone | 29.64% | 29.64% | 16.89% | 0.3985 | 1.74% | - | - | - |
| | | iforest alone | 0.00% | 0.00% | 1.11% | 0.0000 | 0.00% | - | - | 0.2653 |
| | | v5 + iforest | 29.64% | 29.64% | 17.27% | 0.3974 | 1.70% | 0 | 1103 |  |
| | | knn alone | 1.56% | 1.56% | 15.69% | 0.0261 | 0.10% | - | - | 0.4958 |
| | | v5 + knn | 30.27% | 30.27% | 28.85% | 0.3716 | 1.05% | 1603 | 34502 |  |
| | | autoencoder alone | 15.17% | 15.17% | 99.54% | 0.1332 | 0.15% | - | - | 0.0074 |
| | | v5 + autoencoder | 33.23% | 33.23% | 99.54% | 0.2703 | 0.34% | 9140 | 238474 |  |
| | | mahalanobis alone | 37.67% | 37.67% | 36.58% | 0.4208 | 1.03% | - | - | 0.2467 |
| | | v5 + mahalanobis | 38.04% | 38.04% | 36.60% | 0.4240 | 1.04% | 21415 | 56866 |  |
| Portmap (CICDDoS2019) | Portmap | v5 alone | 15.61% | 15.61% | 34.47% | 0.2679 | 0.46% | - | - | - |
| | | iforest alone | 0.25% | 0.25% | 49.97% | 0.0050 | 0.01% | - | - | 0.0024 |
| | | v5 + iforest | 15.80% | 15.80% | 65.21% | 0.2689 | 0.24% | 336 | 1444 |  |
| | | knn alone | 20.41% | 20.41% | 100.00% | 0.3318 | 0.21% | - | - | 0.0117 |
| | | v5 + knn | 29.12% | 29.12% | 100.00% | 0.4420 | 0.29% | 23941 | 3078 |  |
| | | autoencoder alone | 20.93% | 20.93% | 100.00% | 0.3387 | 0.21% | - | - | 0.0112 |
| | | v5 + autoencoder | 29.22% | 29.22% | 100.00% | 0.4432 | 0.29% | 24123 | 3078 |  |
| | | mahalanobis alone | 21.00% | 21.00% | 100.00% | 0.3397 | 0.21% | - | - | 0.0072 |
| | | v5 + mahalanobis | 29.22% | 29.22% | 100.00% | 0.4432 | 0.29% | 24123 | 3078 |  |

## Normalisation `reference`, anomaly budget 1% (secondary)

| Held-out | Unseen families | Path | Recall | Unseen recall | FPR | F1 | P@1% | Anomaly-only TP | Anomaly-only FP | Det. AUROC |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| monday (2017-07-03) | - | v5 alone | n/a | n/a | 3.84% | n/a | n/a | - | - | - |
| | | iforest alone | n/a | n/a | 0.81% | n/a | n/a | - | - | n/a |
| | | v5 + iforest | n/a | n/a | 4.41% | n/a | n/a | 0 | 2107 |  |
| | | knn alone | n/a | n/a | 1.75% | n/a | n/a | - | - | n/a |
| | | v5 + knn | n/a | n/a | 5.10% | n/a | n/a | 0 | 4662 |  |
| | | autoencoder alone | n/a | n/a | 1.16% | n/a | n/a | - | - | n/a |
| | | v5 + autoencoder | n/a | n/a | 4.69% | n/a | n/a | 0 | 3168 |  |
| | | mahalanobis alone | n/a | n/a | 1.55% | n/a | n/a | - | - | n/a |
| | | v5 + mahalanobis | n/a | n/a | 4.96% | n/a | n/a | 0 | 4163 |  |
| tuesday (2017-07-04) | FTP-Patator, SSH-Patator | v5 alone | 0.07% | 0.07% | 0.60% | 0.0011 | 0.12% | - | - | - |
| | | iforest alone | 0.00% | 0.00% | 0.86% | 0.0000 | 0.00% | - | - | 0.8692 |
| | | v5 + iforest | 0.07% | 0.07% | 1.45% | 0.0009 | 0.05% | 0 | 2681 |  |
| | | knn alone | 57.46% | 57.46% | 1.05% | 0.5607 | 35.71% | - | - | 0.9671 |
| | | v5 + knn | 57.54% | 57.54% | 1.61% | 0.4987 | 26.52% | 3984 | 3180 |  |
| | | autoencoder alone | 0.00% | 0.00% | 1.21% | 0.0000 | 0.00% | - | - | 0.9471 |
| | | v5 + autoencoder | 0.07% | 0.07% | 1.78% | 0.0008 | 0.04% | 0 | 3715 |  |
| | | mahalanobis alone | 0.00% | 0.00% | 1.19% | 0.0000 | 0.00% | - | - | 0.9171 |
| | | v5 + mahalanobis | 0.07% | 0.07% | 1.74% | 0.0008 | 0.04% | 0 | 3585 |  |
| wednesday (2017-07-05) | DoS GoldenEye, DoS Hulk, DoS Slowhttptest, DoS Slowloris, Heartbleed | v5 alone | 49.88% | 49.88% | 1.91% | 0.6501 | 20.83% | - | - | - |
| | | iforest alone | 0.00% | 0.00% | 0.69% | 0.0000 | 0.00% | - | - | 0.9033 |
| | | v5 + iforest | 49.88% | 49.88% | 2.58% | 0.6450 | 16.36% | 4 | 2111 |  |
| | | knn alone | 10.36% | 10.36% | 0.91% | 0.1849 | 10.34% | - | - | 0.9448 |
| | | v5 + knn | 57.92% | 57.92% | 2.71% | 0.7108 | 17.75% | 13800 | 2539 |  |
| | | autoencoder alone | 1.30% | 1.30% | 0.77% | 0.0254 | 1.68% | - | - | 0.9434 |
| | | v5 + autoencoder | 50.17% | 50.17% | 2.63% | 0.6471 | 16.18% | 500 | 2267 |  |
| | | mahalanobis alone | 3.24% | 3.24% | 0.99% | 0.0616 | 3.19% | - | - | 0.8890 |
| | | v5 + mahalanobis | 51.62% | 51.62% | 2.84% | 0.6580 | 15.53% | 2989 | 2940 |  |
| thursday (2017-07-06) | Infiltration, Infiltration - Portscan, Web Attack - Brute Force, Web Attack - SQL Injection, Web Attack - XSS | v5 alone | 51.69% | 51.69% | 13.12% | 0.5062 | 3.83% | - | - | - |
| | | iforest alone | 44.19% | 44.19% | 0.87% | 0.5985 | 34.00% | - | - | 0.9876 |
| | | v5 + iforest | 94.98% | 94.98% | 13.94% | 0.7572 | 6.44% | 31123 | 2382 |  |
| | | knn alone | 22.31% | 22.31% | 0.97% | 0.3536 | 18.79% | - | - | 0.8867 |
| | | v5 + knn | 71.80% | 71.80% | 13.80% | 0.6323 | 4.99% | 14455 | 1967 |  |
| | | autoencoder alone | 78.40% | 78.40% | 1.46% | 0.8511 | 35.22% | - | - | 0.9898 |
| | | v5 + autoencoder | 99.59% | 99.59% | 14.14% | 0.7772 | 6.64% | 34440 | 2958 |  |
| | | mahalanobis alone | 98.65% | 98.65% | 1.62% | 0.9618 | 38.12% | - | - | 0.9925 |
| | | v5 + mahalanobis | 99.58% | 99.58% | 14.31% | 0.7751 | 6.57% | 34434 | 3449 |  |
| friday (2017-07-07) | Botnet, DDoS, Portscan | v5 alone | 29.64% | 29.64% | 16.89% | 0.3985 | 1.74% | - | - | - |
| | | iforest alone | 2.13% | 2.13% | 0.80% | 0.0414 | 2.62% | - | - | 0.9666 |
| | | v5 + iforest | 31.58% | 31.58% | 17.27% | 0.4179 | 1.81% | 4931 | 1084 |  |
| | | knn alone | 37.37% | 37.37% | 1.18% | 0.5388 | 24.20% | - | - | 0.8446 |
| | | v5 + knn | 38.02% | 38.02% | 17.45% | 0.4819 | 2.15% | 21345 | 1603 |  |
| | | autoencoder alone | 7.25% | 7.25% | 1.32% | 0.1334 | 5.26% | - | - | 0.9754 |
| | | v5 + autoencoder | 32.33% | 32.33% | 17.78% | 0.4241 | 1.80% | 6843 | 2550 |  |
| | | mahalanobis alone | 2.70% | 2.70% | 1.41% | 0.0518 | 1.89% | - | - | 0.9731 |
| | | v5 + mahalanobis | 32.14% | 32.14% | 17.78% | 0.4222 | 1.79% | 6371 | 2567 |  |
| Portmap (CICDDoS2019) | Portmap | v5 alone | 15.61% | 15.61% | 34.47% | 0.2679 | 0.46% | - | - | - |
| | | iforest alone | 0.00% | 0.00% | 2.38% | 0.0001 | 0.00% | - | - | 0.9355 |
| | | v5 + iforest | 15.61% | 15.61% | 34.98% | 0.2679 | 0.45% | 0 | 24 |  |
| | | knn alone | 99.37% | 99.37% | 49.50% | 0.9903 | 1.99% | - | - | 0.5466 |
| | | v5 + knn | 99.79% | 99.79% | 60.85% | 0.9909 | 1.63% | 149161 | 1239 |  |
| | | autoencoder alone | 100.00% | 100.00% | 100.00% | 0.9869 | 1.00% | - | - | 0.0221 |
| | | v5 + autoencoder | 100.00% | 100.00% | 100.00% | 0.9869 | 1.00% | 149538 | 3078 |  |
| | | mahalanobis alone | 100.00% | 100.00% | 100.00% | 0.9869 | 1.00% | - | - | 0.0023 |
| | | v5 + mahalanobis | 100.00% | 100.00% | 100.00% | 0.9869 | 1.00% | 149538 | 3078 |  |

## Normalisation `reference`, anomaly budget 2% (secondary)

| Held-out | Unseen families | Path | Recall | Unseen recall | FPR | F1 | P@1% | Anomaly-only TP | Anomaly-only FP | Det. AUROC |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| monday (2017-07-03) | - | v5 alone | n/a | n/a | 3.84% | n/a | n/a | - | - | - |
| | | iforest alone | n/a | n/a | 1.87% | n/a | n/a | - | - | n/a |
| | | v5 + iforest | n/a | n/a | 5.36% | n/a | n/a | 0 | 5624 |  |
| | | knn alone | n/a | n/a | 3.15% | n/a | n/a | - | - | n/a |
| | | v5 + knn | n/a | n/a | 6.27% | n/a | n/a | 0 | 9037 |  |
| | | autoencoder alone | n/a | n/a | 1.77% | n/a | n/a | - | - | n/a |
| | | v5 + autoencoder | n/a | n/a | 5.20% | n/a | n/a | 0 | 5052 |  |
| | | mahalanobis alone | n/a | n/a | 2.72% | n/a | n/a | - | - | n/a |
| | | v5 + mahalanobis | n/a | n/a | 5.85% | n/a | n/a | 0 | 7461 |  |
| tuesday (2017-07-04) | FTP-Patator, SSH-Patator | v5 alone | 0.07% | 0.07% | 0.60% | 0.0011 | 0.12% | - | - | - |
| | | iforest alone | 0.00% | 0.00% | 1.60% | 0.0000 | 0.00% | - | - | 0.8692 |
| | | v5 + iforest | 0.07% | 0.07% | 2.19% | 0.0007 | 0.03% | 0 | 5001 |  |
| | | knn alone | 57.75% | 57.75% | 2.05% | 0.4600 | 22.12% | - | - | 0.9671 |
| | | v5 + knn | 57.82% | 57.82% | 2.61% | 0.4184 | 18.29% | 4004 | 6327 |  |
| | | autoencoder alone | 0.00% | 0.00% | 2.09% | 0.0000 | 0.00% | - | - | 0.9471 |
| | | v5 + autoencoder | 0.07% | 0.07% | 2.41% | 0.0007 | 0.03% | 0 | 5704 |  |
| | | mahalanobis alone | 0.12% | 0.12% | 2.17% | 0.0012 | 0.05% | - | - | 0.9171 |
| | | v5 + mahalanobis | 0.19% | 0.19% | 2.69% | 0.0017 | 0.07% | 8 | 6583 |  |
| wednesday (2017-07-05) | DoS GoldenEye, DoS Hulk, DoS Slowhttptest, DoS Slowloris, Heartbleed | v5 alone | 49.88% | 49.88% | 1.91% | 0.6501 | 20.83% | - | - | - |
| | | iforest alone | 1.19% | 1.19% | 1.19% | 0.0231 | 1.01% | - | - | 0.9033 |
| | | v5 + iforest | 50.13% | 50.13% | 3.02% | 0.6438 | 14.37% | 438 | 3522 |  |
| | | knn alone | 12.11% | 12.11% | 1.89% | 0.2094 | 6.08% | - | - | 0.9448 |
| | | v5 + knn | 58.60% | 58.60% | 3.63% | 0.7088 | 14.03% | 14966 | 5459 |  |
| | | autoencoder alone | 3.11% | 3.11% | 1.79% | 0.0583 | 1.72% | - | - | 0.9434 |
| | | v5 + autoencoder | 51.63% | 51.63% | 3.29% | 0.6546 | 13.67% | 3015 | 4400 |  |
| | | mahalanobis alone | 7.17% | 7.17% | 1.64% | 0.1302 | 4.24% | - | - | 0.8890 |
| | | v5 + mahalanobis | 54.75% | 54.75% | 3.39% | 0.6799 | 14.04% | 8362 | 4695 |  |
| thursday (2017-07-06) | Infiltration, Infiltration - Portscan, Web Attack - Brute Force, Web Attack - SQL Injection, Web Attack - XSS | v5 alone | 51.69% | 51.69% | 13.12% | 0.5062 | 3.83% | - | - | - |
| | | iforest alone | 98.18% | 98.18% | 2.00% | 0.9524 | 33.19% | - | - | 0.9876 |
| | | v5 + iforest | 99.34% | 99.34% | 14.78% | 0.7684 | 6.36% | 34260 | 4794 |  |
| | | knn alone | 46.05% | 46.05% | 1.76% | 0.6016 | 20.91% | - | - | 0.8867 |
| | | v5 + knn | 95.28% | 95.28% | 14.44% | 0.7528 | 6.25% | 31343 | 3804 |  |
| | | autoencoder alone | 79.08% | 79.08% | 2.31% | 0.8398 | 25.70% | - | - | 0.9898 |
| | | v5 + autoencoder | 99.72% | 99.72% | 14.79% | 0.7701 | 6.38% | 34534 | 4828 |  |
| | | mahalanobis alone | 99.16% | 99.16% | 2.42% | 0.9495 | 29.25% | - | - | 0.9925 |
| | | v5 + mahalanobis | 99.79% | 99.79% | 14.99% | 0.7681 | 6.30% | 34585 | 5391 |  |
| friday (2017-07-07) | Botnet, DDoS, Portscan | v5 alone | 29.64% | 29.64% | 16.89% | 0.3985 | 1.74% | - | - | - |
| | | iforest alone | 62.33% | 62.33% | 1.64% | 0.7592 | 27.75% | - | - | 0.9666 |
| | | v5 + iforest | 91.58% | 91.58% | 17.78% | 0.8652 | 4.95% | 157911 | 2552 |  |
| | | knn alone | 37.45% | 37.45% | 2.08% | 0.5357 | 15.36% | - | - | 0.8446 |
| | | v5 + knn | 38.02% | 38.02% | 17.98% | 0.4802 | 2.09% | 21363 | 3137 |  |
| | | autoencoder alone | 34.90% | 34.90% | 2.28% | 0.5077 | 13.38% | - | - | 0.9754 |
| | | v5 + autoencoder | 43.84% | 43.84% | 18.52% | 0.5320 | 2.34% | 36181 | 4693 |  |
| | | mahalanobis alone | 48.15% | 48.15% | 2.13% | 0.6396 | 18.56% | - | - | 0.9731 |
| | | v5 + mahalanobis | 77.43% | 77.43% | 18.09% | 0.7825 | 4.14% | 121819 | 3453 |  |
| Portmap (CICDDoS2019) | Portmap | v5 alone | 15.61% | 15.61% | 34.47% | 0.2679 | 0.46% | - | - | - |
| | | iforest alone | 2.06% | 2.06% | 5.39% | 0.0404 | 0.39% | - | - | 0.9355 |
| | | v5 + iforest | 17.00% | 17.00% | 35.70% | 0.2882 | 0.48% | 2460 | 58 |  |
| | | knn alone | 99.91% | 99.91% | 57.06% | 0.9920 | 1.74% | - | - | 0.5466 |
| | | v5 + knn | 99.97% | 99.97% | 61.55% | 0.9918 | 1.61% | 149485 | 1272 |  |
| | | autoencoder alone | 100.00% | 100.00% | 100.00% | 0.9869 | 1.00% | - | - | 0.0221 |
| | | v5 + autoencoder | 100.00% | 100.00% | 100.00% | 0.9869 | 1.00% | 149538 | 3078 |  |
| | | mahalanobis alone | 100.00% | 100.00% | 100.00% | 0.9869 | 1.00% | - | - | 0.0023 |
| | | v5 + mahalanobis | 100.00% | 100.00% | 100.00% | 0.9869 | 1.00% | 149538 | 3078 |  |

## Per-family recall (per-day normalisation, 1% budget; each family is unseen in its fold)

| Family | Held-out | Rows | v5 alone | iforest alone | v5+iforest | knn alone | v5+knn | autoencoder alone | v5+autoencoder | mahalanobis alone | v5+mahalanobis |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Patator | tuesday | 6,933 | 0.07% | 0.00% | 0.07% | 0.00% | 0.07% | 0.00% | 0.07% | 0.00% | 0.07% |
| DoS | wednesday | 171,634 | 49.87% | 1.32% | 50.20% | 8.14% | 55.48% | 1.66% | 50.49% | 5.89% | 54.01% |
| Heartbleed | wednesday | 11 | 81.82% | 9.09% | 90.91% | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% | 100.00% |
| Infiltration | thursday | 71,803 | 51.64% | 0.05% | 51.66% | 98.88% | 99.59% | 99.44% | 99.88% | 99.92% | 99.92% |
| Web | thursday | 104 | 87.50% | 0.00% | 87.50% | 86.54% | 92.31% | 96.15% | 98.08% | 100.00% | 100.00% |
| Bot | friday | 736 | 95.92% | 0.00% | 95.92% | 5.98% | 95.92% | 100.00% | 100.00% | 100.00% | 100.00% |
| DDoS | friday | 95,144 | 77.60% | 0.00% | 77.60% | 0.01% | 77.60% | 1.85% | 77.78% | 7.34% | 79.55% |
| PortScan | friday | 159,066 | 0.65% | 0.00% | 0.65% | 0.04% | 0.67% | 0.11% | 0.72% | 0.08% | 0.67% |
| DDoS-reflection (Portmap) | portmap | 177,197 | 15.61% | 0.11% | 15.68% | 20.23% | 29.02% | 20.89% | 29.22% | 20.83% | 29.22% |

## v4 fusion (EXTRACTOR-SHIFTED - not an unseen-day test for v4)

v4 was trained on the original CICIDS2017 extraction, which contains these days; on the corrected extraction it fires on ~28-32% of benign rows. These rows show what the anomaly path adds on top of that, nothing more.

| Held-out | v4 recall | v4 FPR | v4 + iforest@1% recall | FPR | anomaly-only TP |
|---|---:|---:|---:|---:|---:|
| monday (2017-07-03) | n/a | 31.75% | n/a | 32.06% | 0 |
| tuesday (2017-07-04) | 100.00% | 29.92% | 100.00% | 30.09% | 0 |
| wednesday (2017-07-05) | 100.00% | 29.28% | 100.00% | 29.68% | 0 |
| thursday (2017-07-06) | 99.55% | 29.19% | 99.55% | 29.23% | 0 |
| friday (2017-07-07) | 100.00% | 28.29% | 100.00% | 28.31% | 0 |
| Portmap (CICDDoS2019) | 0.29% | 18.29% | 0.29% | 33.43% | 3 |

## Design

- **normalisation:** {'perday': "v5: signed log1p + (x - median_day)/IQR_day on the day's own unlabelled rows (transductive)", 'reference': 'signed log1p + (x - median)/IQR of the benign TRAINING rows (non-transductive; secondary)'}
- **detector_input_clip:** [-50.0, 50.0]
- **detectors:** {'iforest': 'IsolationForest(n_estimators=200, max_samples=512); score=-score_samples', 'knn': 'mean Euclidean distance to 5 nearest of 20000 benign training rows', 'autoencoder': 'MLPRegressor(48,16,48, relu, max_iter=40, early_stopping) on 50000 standardised benign rows; score=MSE', 'mahalanobis': 'LedoitWolf covariance; score=squared Mahalanobis distance'}
- **anomaly_training:** benign rows of the training part (Flow-ID-grouped 80%) of the training days, sample 200000
- **threshold_rule:** per detector, FPR budgets [0.01, 0.02] on benign rows of the training days' 20% validation split (sample 100000); held-out day never used
- **fusion_rule:** alert = supervised >= its threshold OR anomaly >= its threshold; anomaly-only alerts routed 'unknown_suspicious'
- **supervised_path:** v5 fold model re-fitted with v5's exact code/seed/sampling; threshold compared with v5 results.json. Portmap: stored v5 all-days model, read-only.
- **v4_note:** v4 scored read-only with its frozen threshold; trained on the original CICIDS2017 extraction incl. these days, so v4 and v4-fusion rows measure extractor shift, not unseen-day skill.
- **primary_configuration:** {'normalisation': 'perday', 'detector': 'iforest', 'budget': 0.01}

## Reading these numbers honestly (added after the run)

- **Verdict on the pre-registered primary (per-day normalisation, IsolationForest, 1% budget): negative.** It adds almost nothing.
  - Recall gains: +0.33 points on Wednesday (567 anomaly-only true positives), +0.02 on Thursday, 0 on Tuesday and Friday, +0.07 on Portmap.
  - FPR costs: +0.9 to +3.3 points.
  - The anomaly detectors' held-out AUROC under per-day normalisation is **below 0.5** on Wednesday (0.17), Friday (0.27) and Portmap (0.002). The scores are inverted.
- **Why it fails (a design finding, not a tuning issue):** v5's per-day normalisation centres each day on its own median and IQR. On days where attacks are a large share of the traffic (Wednesday 35%, Friday 47%, Portmap 97%), the attack flows become the "normal" centre, so benign rows look anomalous. Transductive per-day scaling helps a supervised model with extractor shift, but it is unsuitable for unsupervised anomaly scoring.
- **Secondary (reference normalisation: median/IQR from benign *training* rows, non-transductive):** this is where the anomaly layer works on unseen CICIDS2017 days. It is a secondary configuration, so read it as a hypothesis for the next pre-registered study, not as a selected result.
  - **Calibration:** on held-out benign rows the anomaly-alone FPR stays close to the 1% budget (0.69-1.62%). The fused FPR on the training days' validation split is 1.8-2.0%.
  - **Thursday, IsolationForest @1%:** v5+IF reaches 94.98% recall (v5 alone 51.69%) at 13.94% FPR (v5 13.12%). That is 31,123 anomaly-only true positives against 2,382 anomaly-only false positives (Infiltration-Portscan 51.6% -> 95.0%).
  - **Tuesday, kNN @1%:** Patator recall rises from 0.07% to 57.5% at 1.61% fused FPR. P@1% rises from 0.12% to 26.5%.
  - **Wednesday, kNN @1%:** DoS recall rises from 49.9% to 57.9% at 2.71% FPR.
  - **Friday:** kNN @1% lifts DDoS from 77.6% to 99.98%, but PortScan stays at 0.7%. IF @2% lifts PortScan from 0.65% to 99.93% (Friday overall 29.64% -> 91.58% at 17.78% FPR), but IF @1% gives only 3.75%. PortScan flows sit right at the threshold, so this gain is **fragile** and should not be quoted on its own.
  - **No single detector wins on every day:** IF misses Patator, and kNN misses PortScan. A detector ensemble would have to be pre-registered and tested on new data before any claim is made.
- **Cross-dataset (CICDDoS2019 Portmap): no useful gain in any configuration.**
  - With reference normalisation, IF catches 0% at 2.4% FPR. kNN reaches 99.4% recall only at 49.5% FPR. The autoencoder and Mahalanobis flag 100% of rows, benign included.
  - Portmap's benign traffic is a different network, so everything is "anomalous". Benign-only novelty detection does not transfer across networks without re-baselining on the new site's own benign traffic.
- **The fused FPR is dominated by the supervised path** (v5's own 13-17% on Thursday/Friday). The anomaly path adds roughly 1-2 points of FPR. Neither path is operationally deployable at these false-positive rates; the base-rate precision at 1% prevalence stays at or below 38% everywhere.
- **v4 fusion rows are extractor-shifted.** v4 already fires on ~28-32% of benign rows of the corrected extraction, so the anomaly path adds nothing measurable on top. v4's documented figures (dev 99.26% / FPR 4.40%, Friday 0% / 2.14%, Portmap 0.0113%) are unchanged.
- **Reproducibility:** all five v5 fold thresholds were reproduced bit-for-bit, so the supervised path here is exactly the v5 study's model.
- **Not deployed.** Nothing in the live pipeline, Phase 3 bridge or ELK was changed.
