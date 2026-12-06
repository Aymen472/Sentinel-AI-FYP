from pathlib import Path
import download_cse_days_for_domain_v1 as d
d.ROOT=Path(__file__).resolve().parent/'data'/'cse_infiltration_v2'
d.FILES=[('reserved_test','Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv',209249758)]
if __name__=='__main__': d.main()
