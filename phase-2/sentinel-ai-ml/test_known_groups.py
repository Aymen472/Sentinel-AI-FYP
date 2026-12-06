"""Focused protocol checks; no project datasets or models are modified."""
import json
from pathlib import Path
import tempfile
import unittest
import numpy as np
import pandas as pd
from evaluate_known_groups import Components, build_cache, choose_threshold, make_split


class ProtocolTests(unittest.TestCase):
    def test_zero_attack_recall_is_rejected(self):
        _, best = choose_threshold(np.array([0, 0, 1, 1]), np.array([.001, .002, .003, .004]), .90, .01)
        self.assertIsNone(best)

    def test_working_threshold_passes(self):
        _, best = choose_threshold(np.array([0, 0, 1, 1]), np.array([.1, .2, .8, .9]), .90, .01)
        self.assertIsNotNone(best)
        self.assertEqual(best['attack_recall'], 1)
        self.assertEqual(best['false_positive_rate'], 0)

    def test_duplicate_features_link_different_sessions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'source.csv'
            output = root / 'cache'
            output.mkdir()
            pd.DataFrame([
                {'Source IP': '1', 'Destination IP': '2', 'Timestamp': '3/7/2017 1:00', 'Source Port': 1, 'Destination Port': 2, 'Protocol': 6, 'Label': 'BENIGN', 'signal': 3},
                {'Source IP': '9', 'Destination IP': '8', 'Timestamp': '4/7/2017 1:00', 'Source Port': 1, 'Destination Port': 2, 'Protocol': 6, 'Label': 'BENIGN', 'signal': 3},
                {'Source IP': '9', 'Destination IP': '8', 'Timestamp': '4/7/2017 1:01', 'Source Port': 1, 'Destination Port': 2, 'Protocol': 6, 'Label': 'BENIGN', 'signal': 4},
            ]).to_csv(source, index=False)
            _, _, _, groups, stats = build_cache(source, output)
            self.assertEqual(stats['duplicate_feature_rows_removed'], 1)
            self.assertEqual(len(groups), 2)
            self.assertEqual(groups[0], groups[1])

    def test_partitions_have_disjoint_components(self):
        names = ['BENIGN', 'Attack', 'Rare']
        y = np.repeat([0, 1], 100)
        y = np.concatenate([y, [2, 2]])
        groups = np.arange(len(y))
        parts, coverage = make_split(y, groups, names)
        self.assertEqual(coverage['training_only_families'], ['Rare'])
        for a, b in [('train', 'test'), ('train', 'validation'), ('validation', 'test')]:
            self.assertEqual(len(np.intersect1d(parts[a], parts[b])), 0)
        self.assertEqual(coverage['coverage']['test']['Rare'], 0)


if __name__ == '__main__':
    unittest.main()
