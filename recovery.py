#!/usr/bin/env python3

import argparse
import codecs
import binascii
import struct
import threading
import sys


FLASH_OFFSET = 0x50000

SERCOMM_PROTOCOL = 0x8888

BLOCK_SIZE = 512

COMMAND_HARDWARE_INFO = 0
COMMAND_UPGRADE_START = 1
COMMAND_UPGRADE_DATA = 2
COMMAND_REBOOT = 3
COMMAND_UPGRADE_VERIFY = 4
COMMAND_REPROGRAM_START = 5

RESPONSE_OK = 0
RESPONSE_ERROR_PROTOCOL = 5
RESPONSE_ERROR_SEQUENCE = 6
RESPONSE_ERROR_PROGRAM = 7
RESPONSE_ERROR_VERIFY = 9


class Packet:
	packetFormat = '<6s6s6H'
	packetSize = struct.calcsize(packetFormat)

	def __init__(self, socket):
		self.destination = b'\xff' * 6
		self.source = b'\x00' * 6
		self.ether_type = SERCOMM_PROTOCOL
		self.command = COMMAND_HARDWARE_INFO
		self.sequence_number = 0
		self.clear()
		self.socket = socket

	def __str__(self):
		return f'{self.sequence_number} {self.command} {self.byte_offset}' \
			+ f' {self.chunk_offset} {len(self.payload)}'

	def clear(self):
		self.byte_offset = 0
		self.chunk_offset = 0
		self.payload = b''


class Command(Packet):
	def increment(self):
		self.sequence_number += 1
		self.sequence_number %= 0xffff

	def pack(self):
		return struct.pack(self.packetFormat, self.destination, self.source,
			self.ether_type, self.command, self.sequence_number,
			self.byte_offset, self.chunk_offset, len(self.payload)) \
				+ self.payload

	def send(self):
		self.socket.send(self.pack())

	def transfer(self, response):
		while True:
			self.send()

			if not response.receive():
				continue

			if response.sequence_number == self.sequence_number:
				self.increment()
				return True


class Response(Packet):
	responseFormat = '<H'
	responseSize = struct.calcsize(responseFormat)

	def __init__(self, socket):
		Packet.__init__(self, socket)

		self.startCondition = threading.Condition()
		self.doneCondition = threading.Condition()
		self.thread = threading.Thread(target=self.loop, daemon=True)
		self.thread.start()

	def unpack(self, data):
		if data is None or len(data) < self.packetSize:
			return False

		self.destination, self.source, self.ether_type, self.command, \
			self.sequence_number, self.byte_offset, self.chunk_offset, \
			payloadLength = struct.unpack(self.packetFormat,
				data[:self.packetSize])

		if self.ether_type != SERCOMM_PROTOCOL:
			return False

		self.payload = data[self.packetSize:][:payloadLength]
		if len(self.payload) != payloadLength:
			return ValueError(
				f'payload length mismatch: {payloadLength} {len(self.payload)}')

		return True

	def loop(self):
		while True:
			with self.startCondition:
				self.startCondition.wait()

			while True:
				data = self.socket.recv(4096)

				with self.doneCondition:
					if not self.unpack(data):
						continue

					self.doneCondition.notify()
					break

	def receive(self):
		with self.doneCondition:
			with self.startCondition:
				self.startCondition.notify()

			return self.doneCondition.wait(timeout=5)

	def check(self):
		if len(self.payload) != self.responseSize:
			raise ValueError(f'unexpected response size: {len(self.payload)}')

		response, = struct.unpack(self.responseFormat, self.payload)
		if response != RESPONSE_OK:
			raise RuntimeError(f'received nok response: {response}')


class PID:
	magic = b'sErCoMm'
	magicLength = len(magic)

	pidFormat = '<I34s2BHQHI'
	pidSize = struct.calcsize(pidFormat)

	def __init__(self, data):
		self.data = data[:self.pidSize]
		self.reserved_1, self.pid, self.hw_revision, self.function_code, \
			self.company_code, self.reserved_2, self.fw_version, \
			self.reserved_3 = struct.unpack(self.pidFormat, self.data)

	@classmethod
	def size(cls):
		return cls.pidSize + cls.magicLength * 2

	@classmethod
	def search(cls, data):
		offset = data.find(cls.magic)
		if offset < 0:
			raise ValueError('no pid found in data')

		block = data[offset:offset + cls.size()]
		if block[-cls.magicLength:] != cls.magic:
			raise ValueError('pid does not have matching magic values')

		return offset, PID(data[offset + len(cls.magic):])

	@property
	def formatted(self):
		major = (self.fw_version >> 4) & 0xf
		minor = self.fw_version & 0xf
		revision = self.fw_version >> 8
		return f'{major}.{minor}.{revision:02d}'

	def match(self, data):
		other = PID(data)
		errors = []

		if self.pid != other.pid:
			errors.append(
				f'pid mismatch {self.pid} (file) vs. {other.pid} (device)')

		if self.hw_revision != other.hw_revision:
			errors.append('hw revision mismatch {self.hw_revision} (file) vs.'
				f' {other.hw_revision} (device)')

		if self.function_code != other.function_code:
			errors.append(f'function code mismatch {self.function_code} (file)'
				f' vs. {other.function_code} (device)')

		if self.company_code != other.company_code:
			errors.append(f'company code mismatch {self.company_code} (file)'
				f' vs. {other.company_code} (device)')

		if errors:
			print('\n'.join(errors))
			return False

		print(f'pid match ok, going from {other.formatted} to {self.formatted}')
		return True


class Image:
	imageFormat = '<4IQ'
	imageSize = struct.calcsize(imageFormat)

	def __init__(self, data):
		self.offset, self.length, self.crc, self.version, self.reserved \
			= struct.unpack(self.imageFormat, data[:self.imageSize])

	def addOffset(self, offset):
		self.offset += offset

	def pack(self):
		return struct.pack(self.imageFormat, self.offset, self.length, self.crc,
			self.version, self.reserved)


class Header:
	headerMagic = b'Ser\0'
	headerFormat = '<4s2I2BH'
	headerSize = struct.calcsize(headerFormat)
	headerBlockSize = 0x100

	def __init__(self, data):
		self.magic, self.pid2_address, self.header_checksum, imageCount, \
			self.checksum_bitmap, self.reserved \
				= struct.unpack(self.headerFormat, data[:self.headerSize])

		self.images = []
		offset = self.headerSize
		for i in range(imageCount):
			image = Image(data[offset:])
			self.images.append(image)
			offset += image.imageSize

	def header(self):
		return struct.pack(self.headerFormat, self.magic, self.pid2_address,
			self.header_checksum, len(self.images), self.checksum_bitmap,
			self.reserved)

	def pack(self):
		self.header_checksum = 0
		self.header_checksum = binascii.crc32(self.header())

		data = self.header()
		for image in self.images:
			data += image.pack()

		return data + b'\xff' * (self.headerBlockSize - len(data))

	def addOffset(self, offset):
		self.pid2_address += offset
		for image in self.images:
			image.addOffset(offset)


parser = argparse.ArgumentParser(
	description='A network based recovery tool for some SerComm based devices')

parser.add_argument('--interface', help='The network interface to bind to')
parser.add_argument('--flash-offset', type=lambda x: int(x, 0),
	default=FLASH_OFFSET, help='The start address of the firmware in the flash')
parser.add_argument('--force', default=False, action='store_true',
	help='Force firmware delivery even on PID mismatches')

parser.add_argument('firmwarefile')

args = parser.parse_args()

try:
	from scapy.all import conf, Ether, get_if_hwaddr

	class ScapySocket:
		def __init__(self, interface):
			self.socket = conf.L2socket(iface=interface)

		def send(self, data):
			return self.socket.send(data)

		def recv(self, length):
			packet = self.socket.recv(length)
			return bytes(packet[Ether]) if packet and Ether in packet else None

	interface = args.interface if args.interface else conf.iface
	sock = ScapySocket(interface)
	source = codecs.decode(get_if_hwaddr(interface).replace(':', ''), 'hex')

except ImportError:
	import socket

	sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, SERCOMM_PROTOCOL)
	sock.bind((args.interface, 0))
	_, _, _, _, source = sock.getsockname()

response = Response(sock)
command = Command(sock)
command.source = source

print('querying hardware info')

command.command = COMMAND_HARDWARE_INFO
command.source = source
command.transfer(response)

print(f'got hardware info response from {response.source.hex()}')

with open(args.firmwarefile, 'rb') as file:
	firmware = file.read()

print('searching firmware image for product id')

offset, pid = PID.search(firmware)
if not pid.match(response.payload) and not args.force:
	sys.exit(1)

print('product id matched')

offset += pid.size()
header = Header(firmware[offset:])
header.addOffset(FLASH_OFFSET - offset)

data = header.pack()
data += firmware[offset + len(data):]

print('starting upgrade')

command.destination = response.source
command.command = COMMAND_UPGRADE_START
command.transfer(response)
response.check()

for step in [COMMAND_UPGRADE_DATA, COMMAND_UPGRADE_VERIFY]:
	if step == COMMAND_UPGRADE_DATA:
		print('starting data phase, this will erase flash and take a long time')
	else:
		print('starting verify phase')

	# Send a 0 offset data packet to set the initial 1MiB block
	command.clear()
	command.command = step
	command.transfer(response)
	response.check()

	dataOffset = 0
	flashOffset = FLASH_OFFSET
	lastPercent = -1

	while True:
		percent = dataOffset * 100 // len(data)
		if percent != lastPercent:
			if percent % 5 == 0:
				print(f'{percent}% - {dataOffset} / {len(data)}')
			lastPercent = percent

		command.payload = data[dataOffset:][:BLOCK_SIZE]
		if not command.payload:
			break

		command.byte_offset = flashOffset & 0xf
		command.chunk_offset = (flashOffset >> 4) & 0xffff
		command.transfer(response)
		response.check()

		flashOffset += len(command.payload)
		dataOffset += len(command.payload)

print('done, requesting reboot')

command.clear()
command.command = COMMAND_REBOOT
command.send()
