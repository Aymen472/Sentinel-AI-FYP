import unittest
import numpy as np
from evaluate_cicids_operational import threshold_table, choose, metric


class OperationalTests(unittest.TestCase):
    def test_daily_budget_not_aggregate_accuracy(self):
        labels=np.array([0,0,1,1]); scores=np.array([.1,.7,.8,.9])
        counts=np.zeros((4,5),dtype=int);counts[:,0]=1
        rows=threshold_table(labels,scores,counts,np.array([10000,0,0,0,0]),['BENIGN','Attack'])
        selected=choose(rows)
        self.assertTrue(selected['feasible'])
        self.assertGreater(selected['threshold'],.7)
        self.assertEqual(selected['attack_recall'],1)

    def test_reject_all_not_approved(self):
        labels=np.array([0,1]); scores=np.array([1.,.2])
        counts=np.zeros((2,5),dtype=int);counts[:,0]=1
        selected=choose(threshold_table(labels,scores,counts,np.array([1000,0,0,0,0]),['BENIGN','Attack']))
        self.assertFalse(selected['feasible'])
        self.assertEqual(selected['attack_recall'],0)

    def test_original_flow_multiplicity_and_absent_class(self):
        result=metric(np.array([0,1]),np.array([.9,.8]),np.array([10,3]),.5,['BENIGN','Attack','Rare'])
        self.assertEqual(result['fp'],10)
        self.assertEqual(result['tp'],3)
        self.assertIsNone(result['families']['Rare']['attack_recall'])


if __name__=='__main__':unittest.main()
