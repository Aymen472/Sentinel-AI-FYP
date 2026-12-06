import unittest
import numpy as np
from improve_cicids_development import assess,budget_threshold


class CutoffTests(unittest.TestCase):
    def test_float32_ties_are_excluded(self):
        labels=np.array([0,0,1,2]);scores=np.array([.7,.7,.9,.8],dtype=np.float32)
        days=np.zeros((4,5),dtype=np.uint32);days[:,0]=1
        r=assess(labels,scores,days,['BENIGN','Bot','DoS Hulk'])
        self.assertEqual(r['fp'],0)
        self.assertEqual(r['attack_recall'],1)

    def test_strict_budget_and_duplicate_weights(self):
        labels=np.array([0,0,0,1,2]);scores=np.array([.9,.8,.1,.95,.85])
        days=np.zeros((5,5),dtype=np.uint32);days[:,0]=[2,3,49995,1,1]
        r=assess(labels,scores,days,['BENIGN','Bot','DoS Hulk'])
        self.assertEqual(r['fp'],2)
        self.assertEqual(r['worst_projected_false_flows_per_reference_day'],20)
        self.assertGreater(r['threshold'],.8)
        self.assertEqual(r['attack_recall'],1)

    def test_worst_day_controls_cutoff(self):
        labels=np.array([0,0,1,2]);scores=np.array([.4,.8,.95,.9])
        days=np.zeros((4,5),dtype=np.uint32);days[0,0]=100;days[1,1]=100;days[2:,1]=1
        r=assess(labels,scores,days,['BENIGN','Bot','DoS Hulk'])
        self.assertGreater(r['threshold'],.8)
        self.assertEqual(r['fp'],0)


if __name__=='__main__':unittest.main()
