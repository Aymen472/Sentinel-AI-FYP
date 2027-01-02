**R14 of R1-R14**, chosen L30:B0.01

| Rule | Malware flows (95%) | Mean over captures (95%) | miuref / allaple / cridex | Infected hosts | Learned while infected |
|---|---|---|---|---|---|
| E2 | 5.558% ([2.146, 12.156]) | 6.543% ([2.146, 12.156]) | 5.328% / 12.156% / 2.146% | 3/3 | - |
| R14 | 6.198% ([0.217, 19.011]) | 8.089% ([0.217, 19.011]) | 5.039% / 19.011% / 0.217% | 3/3 | 4.05% |

| Network (FPR after learning) | E2 (95% block range) | R14 (95% block range) | Assessable |
|---|---|---|---|
| normal_cse_64_111 | 2.32% ([1.485, 3.492]) | 1.871% ([1.389, 2.52]) | True |
| normal_cse_64_115 | 6.387% ([3.135, 11.897]) | 2.799% ([1.466, 4.531]) | True |
| normal_iot_echo | 1.906% ([1.006, 2.752]) | 1.026% ([0.58, 1.605]) | True |
| normal_iot_hue | 27.907% ([26.935, 28.89]) | 27.633% ([26.655, 28.612]) | True |
| lab21 | 3.807% ([3.185, 4.606]) | 2.676% ([2.287, 3.178]) | True |
| home23 | 6.081% ([6.081, 6.081]) | 9.73% ([9.73, 9.73]) | True |

Owner pooled: E2 3.839%, R14 2.775%. Lab steps: E2 ['A1', 'A2c', 'A3', 'A4', 'A5'], R14 ['A1', 'A3', 'A4', 'A5']. Every network <= 5%: False. Target met: False.
