"""Produce shareable static figures from completed, unchanged evaluation JSON."""
import json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

ROOT=Path(__file__).resolve().parent
RUN=ROOT/'runs/cicids_operational_v2'
OUT=ROOT/'reports/cicids_operational_figures'
OUT.mkdir(exist_ok=True)
results=json.loads((RUN/'results.json').read_text())
known=results['known_all_days']['families']
friday=results['leave_out_2017-07-07']['families']
names=[n for n in known if n!='BENIGN' and known[n]['support']]
fig,ax=plt.subplots(figsize=(10,7))
ax.barh(names,[known[n]['attack_recall']*100 for n in names],color='#147d92')
ax.set_xlim(0,105);ax.set_xlabel('Attack-detection recall (%)')
ax.set_title('Known-family holdout: session/duplicate groups separated')
for i,n in enumerate(names):
    ax.text(1,i,f"n={known[n]['support']}",va='center',color='black',fontsize=8)
ax.invert_yaxis();fig.text(.02,.01,'Retrospective CICIDS2017. Heartbleed has no independent test group. Small supports are uncertain.',fontsize=8)
fig.tight_layout(rect=(0,.03,1,1));fig.savefig(OUT/'known_family_recall.png',dpi=160);plt.close(fig)
names=[n for n in friday if n!='BENIGN' and friday[n]['support']]
fig,ax=plt.subplots(figsize=(8,4))
ax.bar(names,[friday[n]['attack_recall']*100 for n in names],color=['#147d92' if friday[n]['seen_in_training'] else '#c96537' for n in names])
ax.set_ylim(0,105);ax.set_ylabel('Attack-detection recall (%)');ax.set_title('Held-out Friday: unseen-day test')
fig.text(.02,.01,'Orange = family absent from this fold training. Threshold selected on other-day validation only.',fontsize=8)
fig.tight_layout(rect=(0,.04,1,1));fig.savefig(OUT/'friday_unseen_family_recall.png',dpi=160);plt.close(fig)
shap=json.loads((RUN/'known_all_days/xgb_shap_summary.json').read_text())['ranking'][:15]
fig,ax=plt.subplots(figsize=(9,6))
ax.barh([r['feature'] for r in shap],[r['mean_absolute_shap'] for r in shap],color='#147d92')
ax.invert_yaxis();ax.set_xlabel('Mean absolute TreeSHAP contribution (log-odds)')
ax.set_title('XGBoost candidate explanation — 256 validation rows')
fig.text(.02,.01,'Not causal. Not an explanation of the RF candidate. Sample is not family-balanced.',fontsize=8)
fig.tight_layout(rect=(0,.04,1,1));fig.savefig(OUT/'xgb_validation_shap.png',dpi=160);plt.close(fig)
print('Figures saved:',OUT)
