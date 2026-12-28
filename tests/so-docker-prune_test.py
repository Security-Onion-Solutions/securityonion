# Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
# or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
# https://securityonion.net/license; you may not use this file except in compliance with the
# Elastic License 2.0.

import os
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader

path = os.path.join(os.path.dirname(__file__), '..', 'salt', 'common', 'tools', 'sbin', 'so-docker-prune')
loader = SourceFileLoader('so_docker_prune', path)
prune = module_from_spec(spec_from_loader('so_docker_prune', loader))
loader.exec_module(prune)




def image(repo, tag, image_id):
    return {'Repository': repo, 'Tag': tag, 'ID': image_id}


class TestSoImageTags(unittest.TestCase):
    def test_tags_grouped_by_image(self):
        images = [
            image('ghcr.io/repo/so-nginx', '1.31.10', 'a'),
            image('mgr:5000/repo/so-nginx', '1.31.10', 'a'),
            image('mgr:5000/repo/so-redis', '7.4.12', 'b'),
        ]
        self.assertEqual(prune.so_image_tags(images), {
            'a': ['ghcr.io/repo/so-nginx:1.31.10', 'mgr:5000/repo/so-nginx:1.31.10'],
            'b': ['mgr:5000/repo/so-redis:7.4.12'],
        })

    def test_other_and_dangling_images_are_skipped(self):
        images = [
            image('docker.io/library/registry', '3.1.2', 'a'),
            image('mgr:5000/repo/so-nginx', '<none>', 'b'),
            image('<none>', '<none>', 'c'),
        ]
        self.assertEqual(prune.so_image_tags(images), {})


class TestTaggedIds(unittest.TestCase):
    def test_images_with_a_keep_tag(self):
        tags = {
            'a': ['ghcr.io/r/so-pcaptools:v0.1.0', 'mgr:5000/r/so-pcaptools:v0.1.0'],
            'b': ['mgr:5000/r/so-pcaptools:3.5.0'],
            'c': ['mgr:5000/r/so-pcaptools:v0.1.0.1'],
            'd': ['mgr:5000/r/so-nginx:v0.1.0'],
        }
        self.assertEqual(prune.tagged_ids(tags, {'so-pcaptools:v0.1.0'}), {'a'})

    def test_nothing_to_keep(self):
        self.assertEqual(prune.tagged_ids({'a': ['r/so-nginx:1']}, set()), set())

    def test_current_tag_is_kept_though_oldest(self):
        tags = {'a': ['r/so-pcaptools:v0.1.0'], 'b': ['r/so-pcaptools:3.5.0'], 'c': ['r/so-pcaptools:3.5.1']}
        created = {'a': '2026-01', 'b': '2026-02', 'c': '2026-03'}
        kept = prune.tagged_ids(tags, {'so-pcaptools:v0.1.0'})
        self.assertEqual(prune.prunable_tags(tags, created, kept), ['r/so-pcaptools:3.5.0'])


class TestPrunableTags(unittest.TestCase):
    def test_two_or_fewer_images_are_kept(self):
        tags = {'a': ['r/so-nginx:1'], 'b': ['r/so-nginx:2']}
        self.assertEqual(prune.prunable_tags(tags, {'a': '2026-01', 'b': '2026-02'}, set()), [])

    def test_oldest_built_is_removed_whatever_its_version(self):
        tags = {'a': ['r/so-nginx:3.5.0'], 'b': ['r/so-nginx:3.4.0'], 'c': ['r/so-nginx:1.31.10_cc11.6.0']}
        created = {'a': '2026-12-09', 'b': '2026-10-01', 'c': '2026-12-20'}
        self.assertEqual(prune.prunable_tags(tags, created, set()), ['r/so-nginx:3.4.0'])

    def test_image_in_use_is_kept_though_oldest(self):
        tags = {'a': ['r/so-nginx:3.5.0'], 'b': ['r/so-nginx:3.4.0'], 'c': ['r/so-nginx:1.31.10']}
        created = {'a': '2026-12-09', 'b': '2026-10-01', 'c': '2026-09-01'}
        self.assertEqual(prune.prunable_tags(tags, created, {'c'}), ['r/so-nginx:3.4.0'])

    def test_every_image_in_use_is_kept(self):
        tags = {'a': ['r/so-redis:1'], 'b': ['r/so-redis:2'], 'c': ['r/so-redis:3'], 'd': ['r/so-redis:4']}
        created = {'a': '2026-01', 'b': '2026-02', 'c': '2026-03', 'd': '2026-04'}
        self.assertEqual(prune.prunable_tags(tags, created, {'a', 'b', 'c'}), ['r/so-redis:4'])

    def test_all_tags_of_an_image_go_together(self):
        tags = {'a': ['ghcr.io/r/so-nginx:1', 'mgr:5000/r/so-nginx:1'], 'b': ['r/so-nginx:2'], 'c': ['r/so-nginx:3']}
        created = {'a': '2026-01', 'b': '2026-02', 'c': '2026-03'}
        self.assertEqual(prune.prunable_tags(tags, created, set()), ['ghcr.io/r/so-nginx:1', 'mgr:5000/r/so-nginx:1'])

    def test_image_names_are_pruned_separately(self):
        tags = {'a': ['r/so-nginx:1'], 'b': ['r/so-nginx:2'], 'c': ['r/so-redis:1'], 'd': ['r/so-redis:2'], 'e': ['r/so-redis:3']}
        created = {'a': '2026-01', 'b': '2026-02', 'c': '2026-01', 'd': '2026-02', 'e': '2026-03'}
        self.assertEqual(prune.prunable_tags(tags, created, set()), ['r/so-redis:1'])
